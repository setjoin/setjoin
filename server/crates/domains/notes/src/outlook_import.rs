//! E02 HTTP command boundary. The database classifies each source record.
pub mod plan;

use super::{
    deadline, decode_required, envelope, failed, parse_optional_uuid, parse_uuid, rejected,
    request_digest, sql, uuid_text, NotesError,
};
use crate::canonical;
use serde_json::{json, Value};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_pg::{CommandOutcome, StatementFailure, ToSql};
use sha2::{Digest as _, Sha256};

pub const IMPORT_BODY_LIMIT: usize = 2 * 1024 * 1024;
const MAX_ITEMS: usize = 500;
const MAX_JSON_DEPTH: usize = 16;
const CONTENT_DEPTH: usize = 4;
const MAX_RECORD_BYTES: usize = 262_144;
const MAX_RUN_CHUNK: i32 = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    BatchCreate,
    BatchesList,
    BatchGet,
    BatchRun,
    BatchCancel,
    ItemsList,
    ItemCorrect,
    ItemResolve,
}

#[derive(Clone, Copy)]
enum Part {
    Envelope,
    Items,
    Record { staging: bool },
    Content { staging: bool },
    Text { staging: bool },
    Other,
}

pub(super) fn check_json(value: &Value, depth: usize) -> Result<(), NotesError> {
    // The offline planner also checks standalone replacements at record depth.
    let part = if depth == 3 {
        Part::Record { staging: false }
    } else {
        Part::Envelope
    };
    check_value(value, depth, part)
}

fn check_value(value: &Value, depth: usize, part: Part) -> Result<(), NotesError> {
    use Part::*;
    if depth > MAX_JSON_DEPTH {
        return Err(NotesError::InvalidDocument);
    }
    let next = depth.checked_add(1).ok_or(NotesError::InvalidDocument)?;
    match value {
        Value::Object(map) => {
            for (key, val) in map {
                if key.chars().any(char::is_control) {
                    return Err(NotesError::InvalidDocument);
                }
                let child = match (part, key.as_str()) {
                    (Envelope, "items") => Items,
                    (Envelope, "record") => Record { staging: false },
                    (Record { staging } | Content { staging }, "content") => Content { staging },
                    (Content { staging }, "text") if value["type"] == "text" => Text { staging },
                    _ => Other,
                };
                check_value(val, next, child)?;
            }
        }
        Value::Array(items) => {
            let child = match part {
                Items => Record { staging: true },
                Content { .. } => part,
                _ => Other,
            };
            for item in items {
                check_value(item, next, child)?;
            }
        }
        Value::String(s) => {
            if s.chars().any(|c| match part {
                // Unsupported body controls are quarantined by prepare_record.
                Text { staging: true } => c == '\0',
                Text { staging: false } => c.is_control() && !matches!(c, '\r' | '\n' | '\t'),
                _ => c.is_control(),
            }) {
                return Err(NotesError::InvalidDocument);
            }
        }
        _ => {}
    }
    Ok(())
}

fn check_records(items: &[Value]) -> Result<(), NotesError> {
    if !(1..=MAX_ITEMS).contains(&items.len()) {
        return Err(NotesError::InvalidRequest);
    }
    let mut remaining = IMPORT_BODY_LIMIT;
    for item in items {
        charge_record(item, &mut remaining)?;
    }
    Ok(())
}

fn charge_record(item: &Value, remaining: &mut usize) -> Result<(), NotesError> {
    let size = item.to_string().len();
    if size > MAX_RECORD_BYTES {
        return Err(NotesError::DocumentTooLarge);
    }
    *remaining = remaining
        .checked_sub(size)
        .ok_or(NotesError::DocumentTooLarge)?;
    Ok(())
}

// V021 rejects controls even in text leaves. Use the editor's paragraph
// representation, retaining marks on each run and empty lines between runs.
fn format_runs(
    leaves: &[Value],
    mut as_paragraphs: bool,
    next: Option<&Value>,
    blocks: &mut Vec<Value>,
    budget: &mut usize,
) -> Result<(), NotesError> {
    let mut line = Vec::new();
    let mut previous_cr = false;
    let last_text = leaves.iter().rposition(|leaf| leaf["text"] != "");
    for (i, leaf) in leaves.iter().enumerate() {
        let text = leaf["text"].as_str().ok_or(NotesError::InvalidDocument)?;
        if !text.chars().any(char::is_control) {
            if !text.is_empty() {
                previous_cr = false;
            }
            line.push(leaf.clone());
            continue;
        }
        // A real line break always requires paragraph boundaries.
        as_paragraphs |= text.contains(['\r', '\n']);
        // The preceding run already emitted the CR break. Consume exactly
        // one adjacent LF, keeping the remaining text under this run's marks.
        let text = if previous_cr {
            text.strip_prefix('\n').unwrap_or(text)
        } else {
            text
        };
        previous_cr = text.ends_with('\r');
        // A following paragraph can already represent the LF of a split
        // CRLF. At the end of the document a trailing CR is itself a break.
        let text = if Some(i) == last_text && next.is_some_and(|n| n["type"] == "paragraph") {
            text.strip_suffix('\r').unwrap_or(text)
        } else {
            text
        };
        // Splitting must never hide tag-like markup from the reducer.
        if text.split('<').skip(1).any(|part| {
            matches!(
                part.as_bytes().first(),
                Some(b'!' | b'?' | b'/' | b'A'..=b'Z' | b'a'..=b'z')
            ) && part.contains('>')
        }) {
            return Err(NotesError::InvalidDocument);
        }
        let mut run = leaf.clone();
        run["text"] = Value::String(String::new());
        // Bound repeated marks before cloning, even for a very long link.
        let overhead = run.to_string().len();
        for (index, segment) in text.replace("\r\n", "\n").split(['\r', '\n']).enumerate() {
            if index != 0 {
                *budget = budget
                    .checked_sub(r#"{"type":"paragraph","content":[]}"#.len())
                    .ok_or(NotesError::DocumentTooLarge)?;
                blocks.push(json!({"type":"paragraph","content":std::mem::take(&mut line)}));
            }
            if !segment.is_empty() {
                *budget = budget
                    .checked_sub(overhead)
                    .ok_or(NotesError::DocumentTooLarge)?;
                let mut part = run.clone();
                part["text"] = Value::String(segment.replace('\t', "    "));
                line.push(part);
            }
        }
    }
    if as_paragraphs {
        blocks.push(json!({"type":"paragraph","content":line}));
    } else {
        blocks.extend(line);
    }
    Ok(())
}

fn format_blocks(node: &mut Value, depth: usize, budget: &mut usize) -> Result<(), NotesError> {
    let Some(children) = node.get_mut("content").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    let mut source = std::mem::take(children).into_iter().peekable();
    while let Some(mut child) = source.next() {
        if child["type"] == "paragraph" {
            let Some(leaves) = child["content"].as_array() else {
                children.push(child);
                continue;
            };
            format_runs(leaves, true, source.peek(), children, budget)?;
        } else if child["type"] == "text" {
            // Direct list/task text can also split a CRLF across runs.
            // A structural child ends the run, even if its text starts with LF.
            let mut runs = vec![child];
            while let Some(run) = source.next_if(|run| run["type"] == "text") {
                runs.push(run);
            }
            if runs.iter().any(|run| {
                run["text"]
                    .as_str()
                    .is_some_and(|s| s.chars().any(char::is_control))
            }) {
                // Preserve the historical paragraph for duplicate detection and search.
                // Wrapping adds content / paragraph / content / text / value below this
                // item. At the depth limit, only keep direct runs when the item end
                // or an empty paragraph already supplies the trailing search break.
                let keep_direct = depth + 5 > MAX_JSON_DEPTH
                    && source.peek().is_none_or(|next| {
                        next["type"] == "paragraph"
                            && next["content"].as_array().is_none_or(Vec::is_empty)
                    });
                format_runs(&runs, !keep_direct, source.peek(), children, budget)?;
            } else {
                children.extend(runs);
            }
        } else {
            format_blocks(&mut child, depth + 2, budget)?;
            children.push(child);
        }
    }
    Ok(())
}

fn escaped_document(content: &Value) -> String {
    use std::fmt::Write as _;
    // JSON already escapes C0, but DEL and C1 also fail the SQL text guard.
    let mut escaped = String::new();
    for c in content.to_string().chars() {
        if c.is_control() {
            let _ = write!(escaped, "\\u{:04x}", u32::from(c));
        } else {
            escaped.push(c);
        }
    }
    escaped
}

pub(super) fn prepare_record(record: &mut Value, staging: bool) -> Result<(), NotesError> {
    if check_value(record, 3, Part::Other).is_ok() {
        return Ok(());
    }
    let content = record
        .get_mut("content")
        .ok_or(NotesError::InvalidDocument)?;
    let mut formatted = content.clone();
    let mut budget = MAX_RECORD_BYTES;
    let result = canonical::validate_content(content)
        .and_then(|()| format_blocks(&mut formatted, CONTENT_DEPTH, &mut budget))
        .and_then(|()| canonical::validate_content(&formatted))
        .and_then(|()| check_value(&formatted, CONTENT_DEPTH, Part::Other));
    match result {
        Ok(()) => *content = formatted,
        // Keep an invalid document recoverable as escaped source JSON. A
        // string cannot pass the reducer's canonical document validation.
        Err(_) if staging => *content = Value::String(escaped_document(content)),
        Err(error) => return Err(error),
    }
    Ok(())
}

fn check_correction(record: &Value) -> Result<(), NotesError> {
    check_records(std::slice::from_ref(record))?;
    // During staging timestamp errors are recoverable per item in SQL.
    for key in ["sourceCreatedAt", "sourceModifiedAt"] {
        if !record[key].is_null()
            && record[key]
                .as_str()
                .and_then(setjoin_contracts::rfc3339::parse_strict)
                .is_none()
        {
            return Err(NotesError::InvalidRequest);
        }
    }
    Ok(())
}

pub(super) fn validate(action: Action, raw: &[u8]) -> Result<Value, NotesError> {
    use Action::*;
    if raw.len() > IMPORT_BODY_LIMIT {
        return Err(NotesError::DocumentTooLarge);
    }
    let mut body: Value =
        setjoin_contracts::json::parse_json(raw).map_err(|_| NotesError::InvalidRequest)?;
    check_json(&body, 1)?;
    let keys: &[&str] = match action {
        BatchCreate => {
            let mut items = body
                .get_mut("items")
                .and_then(Value::as_array_mut)
                .map(std::mem::take)
                .ok_or(NotesError::InvalidRequest)?;
            check_records(&items)?;
            // Charge the empty array's envelope and separators before formatting can expand records.
            let mut remaining = IMPORT_BODY_LIMIT
                .checked_sub(body.to_string().len())
                .and_then(|n| n.checked_sub(items.len() - 1))
                .ok_or(NotesError::DocumentTooLarge)?;
            for item in &mut items {
                prepare_record(item, true)?;
                charge_record(item, &mut remaining)?;
            }
            body["items"] = Value::Array(items);
            let standard = match body.get("targetMode").and_then(Value::as_str) {
                Some("quick_notes") => false,
                Some("section") => true,
                _ => return Err(NotesError::InvalidRequest),
            };
            for key in ["targetSectionId", "targetNotebookId"] {
                if standard {
                    let id = body
                        .get(key)
                        .and_then(Value::as_str)
                        .ok_or(NotesError::InvalidRequest)?;
                    parse_uuid(id)?;
                } else if body.get(key).is_some() {
                    return Err(NotesError::InvalidRequest);
                }
            }
            &["targetMode", "targetSectionId", "targetNotebookId", "items"]
        }
        BatchRun => {
            if let Some(limit) = body.get("limit") {
                if !limit
                    .as_i64()
                    .is_some_and(|n| (1..=i64::from(MAX_RUN_CHUNK)).contains(&n))
                {
                    return Err(NotesError::InvalidRequest);
                }
            }
            &["expectedRevision", "limit"]
        }
        BatchCancel => &["expectedRevision"],
        ItemCorrect => {
            let record = body
                .get_mut("record")
                .filter(|r| r.is_object())
                .ok_or(NotesError::InvalidRequest)?;
            check_json(record, 3)?;
            check_records(std::slice::from_ref(record))?;
            prepare_record(record, false)?;
            check_correction(record)?;
            &["expectedRevision", "record"]
        }
        ItemResolve => {
            match (
                body["resolution"].as_str(),
                body.get("expectedPageRevision"),
            ) {
                (Some("apply_update"), Some(value)) if value.as_i64().is_some_and(|n| n > 0) => {}
                (Some("keep_existing" | "save_as_copy"), None) => {}
                _ => return Err(NotesError::InvalidRequest),
            }
            &["expectedRevision", "resolution", "expectedPageRevision"]
        }
        _ => return Err(NotesError::InvalidRequest),
    };
    if body
        .as_object()
        .is_none_or(|map| map.keys().any(|key| !keys.contains(&key.as_str())))
        || (action != BatchCreate && !body["expectedRevision"].as_i64().is_some_and(|n| n > 0))
    {
        return Err(NotesError::InvalidRequest);
    }
    Ok(body)
}

pub struct Query<'a> {
    pub action: Action,
    pub batch: Option<&'a str>,
    pub limit: i32,
    pub cursor: Option<&'a str>,
    pub state: Option<&'a str>,
}

fn batch_cursor(cursor: Option<&str>) -> Result<Option<String>, NotesError> {
    parse_optional_uuid(cursor).map_err(|_| NotesError::InvalidQuery)
}

pub async fn read(
    factory: &TxFactory,
    user: &UserPrincipal,
    query: Query<'_>,
) -> Result<Value, StatementFailure> {
    let actor = user.user().get();
    let batch = parse_optional_uuid(query.batch).map_err(failed)?;
    let rows = match query.action {
        Action::BatchesList => {
            let cursor = batch_cursor(query.cursor).map_err(failed)?;
            factory
                .run_user_read_contract(
                    user,
                    &sql::IMPORT_BATCHES_LIST,
                    &[&actor, &query.limit, &cursor],
                )
                .await?
        }
        Action::BatchGet => {
            factory
                .run_user_read_contract(user, &sql::IMPORT_BATCH_GET, &[&actor, &batch])
                .await?
        }
        Action::ItemsList => {
            let cursor = query
                .cursor
                .map(str::parse::<i32>)
                .transpose()
                .map_err(|_| failed(NotesError::InvalidQuery))?;
            factory
                .run_user_read_contract(
                    user,
                    &sql::IMPORT_ITEMS_LIST,
                    &[&actor, &batch, &query.state, &query.limit, &cursor],
                )
                .await?
        }
        _ => return Err(failed(NotesError::InvalidRequest)),
    };
    decode_required(rows)
}

pub struct Write<'a> {
    pub action: Action,
    pub batch: Option<&'a str>,
    pub item: Option<&'a str>,
    pub raw: &'a [u8],
    pub operation: [u8; 16],
    pub ip: &'a str,
}

pub async fn write(
    factory: &TxFactory,
    user: &UserPrincipal,
    cmd: Write<'_>,
) -> CommandOutcome<Value, StatementFailure> {
    use Action::*;
    let body = match validate(cmd.action, cmd.raw) {
        Ok(v) => v,
        Err(e) => return rejected(e),
    };
    let (Ok(batch), Ok(item)) = (
        parse_optional_uuid(cmd.batch),
        parse_optional_uuid(cmd.item),
    ) else {
        return rejected(NotesError::InvalidRequest);
    };
    let actor = user.user().get();
    let operation = uuid_text(cmd.operation);
    let package_sha = format!("{:x}", Sha256::digest(cmd.raw));
    let revision = body["expectedRevision"].as_i64();
    let page_revision = body["expectedPageRevision"].as_i64();
    let resolution = body["resolution"].as_str();
    let limit = body["limit"]
        .as_i64()
        .and_then(|n| i32::try_from(n).ok())
        .unwrap_or(MAX_RUN_CHUNK);
    let record = body.get("record").map(Value::to_string);
    // Stage the validated representation. The package and replay digests
    // above still identify the exact bytes submitted by the caller.
    let package = (cmd.action == BatchCreate).then(|| body.to_string());
    let (contract, mut params): (_, Vec<&(dyn ToSql + Sync)>) = match cmd.action {
        BatchCreate => (
            &sql::IMPORT_BATCH_CREATE,
            vec![&actor, &package, &package_sha],
        ),
        BatchRun => (
            &sql::IMPORT_BATCH_RUN,
            vec![&actor, &batch, &revision, &limit],
        ),
        BatchCancel => (&sql::IMPORT_BATCH_CANCEL, vec![&actor, &batch, &revision]),
        ItemCorrect => (
            &sql::IMPORT_ITEM_CORRECT,
            vec![&actor, &batch, &item, &revision, &record],
        ),
        ItemResolve => (
            &sql::IMPORT_ITEM_RESOLVE,
            vec![
                &actor,
                &batch,
                &item,
                &revision,
                &resolution,
                &page_revision,
            ],
        ),
        _ => return rejected(NotesError::InvalidRequest),
    };
    let digest = request_digest(
        contract.id,
        &[
            ("batch", batch.as_deref().unwrap_or_default()),
            ("item", item.as_deref().unwrap_or_default()),
            ("body", &package_sha),
        ],
    );
    let env = envelope(user.user(), user.generation(), cmd.operation, &digest);
    // Use a server-known UUID for correlation. Arbitrary HTTP headers stay out of audit rows.
    params.push(&operation);
    params.push(&digest);
    params.push(&operation);
    params.push(&cmd.ip);
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            contract,
            &params,
            decode_required,
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notes_workspace_facade::NotesWorkspace;

    fn note(text: &str) -> Value {
        json!({
            "sourceAccountKey":"account", "sourceItemId":"item",
            "content":{"type":"doc","content":[{"type":"paragraph","content":[
                {"type":"text","text":text,"marks":[{"type":"bold"}]}
            ]}]}
        })
    }

    #[test]
    fn windows_text_survives_staging_and_correction() {
        let record = note("First line\r\n\tSecond line\n\nLast\r\n");
        let raw = json!({"targetMode":"quick_notes","items":[record,{}]}).to_string();
        let batch = NotesWorkspace::preflight_outlook(raw.as_bytes()).unwrap();
        assert_eq!(
            batch.package_sha256,
            <[u8; 32]>::from(<Sha256 as sha2::Digest>::digest(raw.as_bytes()))
        );
        let staged = validate(Action::BatchCreate, raw.as_bytes()).unwrap();
        check_value(&staged, 1, Part::Other).unwrap();
        assert_eq!(staged["items"][1], json!({}));
        let doc = &staged["items"][0]["content"];
        canonical::validate_content(doc).unwrap();
        let lines = doc["content"].as_array().unwrap();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0]["content"][0]["text"], "First line");
        assert_eq!(lines[1]["content"][0]["text"], "    Second line");
        assert_eq!(lines[1]["content"][0]["marks"], json!([{"type":"bold"}]));
        assert_eq!(lines[2]["content"], json!([]));
        assert_eq!(lines[3]["content"][0]["text"], "Last");
        assert_eq!(lines[4]["content"], json!([]));

        let patch = json!({"expectedRevision":2,"record":record});
        let corrected = validate(Action::ItemCorrect, patch.to_string().as_bytes()).unwrap();
        assert_eq!(corrected["record"], staged["items"][0]);
    }

    #[test]
    fn split_crlf_keeps_marks_empty_lines_and_structural_breaks_on_correction() {
        let mut record = note("");
        let bold = json!([{"type":"bold"}]);
        let italic = json!([{"type":"italic"}]);
        let link = json!([{"type":"link","attrs":{"href":"https://example.test/"}}]);
        record["content"]["content"] = json!([
            {"type":"paragraph","content":[
                {"type":"text","text":"First\r","marks":bold},
                {"type":"text","text":"\nMiddle\r","marks":italic},
                {"type":"text","text":"\n\r","marks":bold},
                {"type":"text","text":"\n\tLast","marks":link}
            ]},
            {"type":"paragraph","content":[{"type":"text","text":"Next\r"}]},
            {"type":"paragraph","content":[{"type":"text","text":"\nSeparate"}]}
        ]);
        let raw = json!({"targetMode":"quick_notes","items":[record]}).to_string();
        let staged = validate(Action::BatchCreate, raw.as_bytes()).unwrap();
        assert_eq!(
            staged["items"][0]["content"]["content"],
            json!([
                {"type":"paragraph","content":[{"type":"text","text":"First","marks":bold}]},
                {"type":"paragraph","content":[{"type":"text","text":"Middle","marks":italic}]},
                {"type":"paragraph","content":[]},
                {"type":"paragraph","content":[{"type":"text","text":"    Last","marks":link}]},
                {"type":"paragraph","content":[{"type":"text","text":"Next"}]},
                {"type":"paragraph","content":[]},
                {"type":"paragraph","content":[{"type":"text","text":"Separate"}]}
            ])
        );
        let correction = json!({"expectedRevision":2,"record":record}).to_string();
        let corrected = validate(Action::ItemCorrect, correction.as_bytes()).unwrap();
        assert_eq!(corrected["record"], staged["items"][0]);
        let retry = validate(Action::ItemCorrect, corrected.to_string().as_bytes()).unwrap();
        assert_eq!(retry, corrected);
    }

    #[test]
    fn direct_list_runs_pair_only_adjacent_crlf() {
        for (list, item) in [("bulletList", "listItem"), ("taskList", "taskItem")] {
            let mut record = note("");
            record["content"]["content"] = json!([{"type":list,"content":[{"type":item,"content":[
                {"type":"paragraph","content":[]},
                {"type":"text","text":"a\r","marks":[{"type":"bold"}]},
                {"type":"text","text":"\n\nb\r","marks":[{"type":"italic"}]},
                {"type":"text","text":"c"},
                {"type":"text","text":"\nd"}
            ]}]}]);
            let raw = json!({"targetMode":"quick_notes","items":[record]}).to_string();
            let staged = validate(Action::BatchCreate, raw.as_bytes()).unwrap();
            assert_eq!(
                staged["items"][0]["content"]["content"][0]["content"][0]["content"],
                json!([
                    {"type":"paragraph","content":[]},
                    {"type":"paragraph","content":[{"type":"text","text":"a","marks":[{"type":"bold"}]}]},
                    {"type":"paragraph","content":[]},
                    {"type":"paragraph","content":[{"type":"text","text":"b","marks":[{"type":"italic"}]}]},
                    {"type":"paragraph","content":[{"type":"text","text":"c"}]},
                    {"type":"paragraph","content":[{"type":"text","text":"d"}]}
                ])
            );
        }
    }

    #[test]
    fn already_split_crlf_does_not_add_blank_paragraphs() {
        let mut record = note("First\r");
        record["content"]["content"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"paragraph","content":[{"type":"text","text":"Second"}]}));
        let raw = json!({"targetMode":"quick_notes","items":[record]}).to_string();
        let staged = validate(Action::BatchCreate, raw.as_bytes()).unwrap();
        let lines = staged["items"][0]["content"]["content"].as_array().unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["content"][0]["text"], "First");
        assert_eq!(lines[1]["content"][0]["text"], "Second");
    }

    #[test]
    fn empty_marked_runs_preserve_existing_and_terminal_breaks() -> Result<(), NotesError> {
        let mut record = note("");
        let empty = json!({"type":"text","text":"","marks":[{"type":"italic"}]});
        record["content"]["content"] = json!([
            {"type":"paragraph","content":[{"type":"text","text":"First\r"},empty]},
            {"type":"paragraph","content":[{"type":"text","text":"Second\r"},empty]}
        ]);
        let raw = json!({"targetMode":"quick_notes","items":[record]}).to_string();
        let staged = validate(Action::BatchCreate, raw.as_bytes())?;
        assert_eq!(
            staged["items"][0]["content"]["content"],
            json!([
                {"type":"paragraph","content":[{"type":"text","text":"First"},empty]},
                {"type":"paragraph","content":[{"type":"text","text":"Second"}]},
                {"type":"paragraph","content":[empty]}
            ])
        );
        let patch = json!({"expectedRevision":2,"record":record}).to_string();
        let corrected = validate(Action::ItemCorrect, patch.as_bytes())?;
        assert_eq!(corrected["record"], staged["items"][0]);
        Ok(())
    }

    #[test]
    fn unimportable_text_is_recoverable_by_ordinal() {
        let good = note("unchanged");
        for text in ["bad\u{1}text", "bad\u{85}text", "<tag\r\nattr>"] {
            let mut bad = note(text);
            bad["sourceItemId"] = json!("other");
            let raw = json!({"targetMode":"quick_notes","items":[bad,good]}).to_string();
            let staged = validate(Action::BatchCreate, raw.as_bytes()).unwrap();
            check_value(&staged, 1, Part::Other).unwrap();
            assert_eq!(staged["items"][1], good);
            let quarantined = &staged["items"][0]["content"];
            assert!(canonical::validate_content(quarantined).is_err());
            let original: Value =
                setjoin_contracts::json::parse_json(quarantined.as_str().unwrap().as_bytes())
                    .unwrap();
            assert_eq!(original, bad["content"]);
            let patch = json!({"expectedRevision":2,"record":bad});
            assert!(validate(Action::ItemCorrect, patch.to_string().as_bytes()).is_err());
        }
    }

    #[test]
    fn quarantine_escaping_counts_toward_record_and_batch_limits() {
        // Each C1 control becomes six bytes in the escaped document and
        // seven when its backslash is escaped in the staged JSON string.
        for (controls, count) in [(40_000, 1), (18_000, 17)] {
            let items = vec![note(&"\u{85}".repeat(controls)); count];
            check_records(&items).unwrap();
            let raw = json!({"targetMode":"quick_notes","items":items}).to_string();
            assert!(raw.len() <= IMPORT_BODY_LIMIT);
            assert_eq!(
                NotesWorkspace::preflight_outlook(raw.as_bytes()),
                Err(NotesError::DocumentTooLarge)
            );
            assert_eq!(
                validate(Action::BatchCreate, raw.as_bytes()),
                Err(NotesError::DocumentTooLarge)
            );
        }
    }

    #[test]
    fn staged_package_limit_includes_envelope_and_record_separators() -> Result<(), NotesError> {
        let mut items = vec![json!("x".repeat(MAX_RECORD_BYTES - 2)); 7];
        items.push(note("    "));
        items.push(json!(""));
        let mut body = json!({"targetMode":"quick_notes","items":items});
        let padding = IMPORT_BODY_LIMIT - body.to_string().len();
        body["items"][7] = note("\t");
        body["items"][8] = json!("x".repeat(padding));
        let staged = validate(Action::BatchCreate, body.to_string().as_bytes())?;
        assert_eq!(staged.to_string().len(), IMPORT_BODY_LIMIT);

        body["items"][8] = json!("x".repeat(padding + 1));
        let raw = body.to_string();
        assert!(raw.len() < IMPORT_BODY_LIMIT);
        assert_eq!(
            validate(Action::BatchCreate, raw.as_bytes()),
            Err(NotesError::DocumentTooLarge)
        );
        Ok(())
    }

    #[test]
    fn excessive_line_expansion_is_isolated_and_corrections_stay_bounded() {
        let excessive = note(&"\n".repeat(canonical::CONTENT_NODES_MAX));
        let good = note("valid");
        let raw = json!({"targetMode":"quick_notes","items":[excessive,good]}).to_string();
        let staged = validate(Action::BatchCreate, raw.as_bytes()).unwrap();
        assert!(staged["items"][0]["content"].is_string());
        assert_eq!(staged["items"][1], good);
        let patch = json!({"expectedRevision":2,"record":excessive});
        assert_eq!(
            validate(Action::ItemCorrect, patch.to_string().as_bytes()),
            Err(NotesError::DocumentTooLarge)
        );
    }

    #[test]
    fn formatting_is_limited_to_note_text() {
        let mut bad_link = note("ok");
        bad_link["content"]["content"][0]["content"][0]["marks"] =
            json!([{"type":"link","attrs":{"href":"https://example.org/\t"}}]);
        for item in [
            note("nul\0"),
            bad_link,
            json!({"sourceItemId":"id\n"}),
            json!({"title":"bad\r\n"}),
            json!({"text":"bad\t","type":"text"}),
            json!({"content":{"type":"text","te\txt":"bad"}}),
        ] {
            let raw = json!({"targetMode":"quick_notes","items":[item]}).to_string();
            assert_eq!(
                validate(Action::BatchCreate, raw.as_bytes()),
                Err(NotesError::InvalidDocument)
            );
            assert_eq!(
                NotesWorkspace::preflight_outlook(raw.as_bytes()),
                Err(NotesError::InvalidDocument)
            );
        }
    }

    #[test]
    fn page_revision_is_required_only_for_apply_update() {
        for resolution in ["apply_update", "keep_existing", "save_as_copy"] {
            let mut body = json!({"expectedRevision": 1, "resolution": resolution});
            let check = |body: &Value| validate(Action::ItemResolve, body.to_string().as_bytes());
            if resolution == "apply_update" {
                assert_eq!(check(&body), Err(NotesError::InvalidRequest));
            } else {
                assert!(check(&body).is_ok());
            }
            for invalid in [
                json!(null),
                json!(0),
                json!(-1),
                json!(1.5),
                json!("1"),
                json!(u64::MAX),
            ] {
                body["expectedPageRevision"] = invalid;
                assert_eq!(check(&body), Err(NotesError::InvalidRequest));
            }
            body["expectedPageRevision"] = json!(i64::MAX);
            if resolution == "apply_update" {
                assert!(check(&body).is_ok());
            } else {
                assert_eq!(check(&body), Err(NotesError::InvalidRequest));
            }
        }
    }

    #[test]
    fn batches_cursor_uses_query_errors() {
        assert_eq!(batch_cursor(None), Ok(None));
        let id = "91000100-0000-4000-8000-000000000301";
        assert_eq!(batch_cursor(Some(id)), Ok(Some(id.to_string())));
        for bad in ["", "bad", "00000000-0000-0000-0000-000000000000"] {
            assert_eq!(batch_cursor(Some(bad)), Err(NotesError::InvalidQuery));
        }
    }

    #[test]
    fn bounded_recoverable_packages_and_strict_corrections() {
        let body = br#"{"targetMode":"quick_notes","items":[{},{"mailRefs":[]}]}"#;
        assert!(validate(Action::BatchCreate, body).is_ok());
        assert!(validate(
            Action::BatchCreate,
            br#"{"items":[],"items":[{}],"targetMode":"quick_notes"}"#
        )
        .is_err());
        assert!(validate(Action::BatchCreate, &vec![b' '; IMPORT_BODY_LIMIT + 1]).is_err());
        assert!(check_records(&vec![json!("x".repeat(256 * 1024 - 2)); 8]).is_ok());
        assert!(check_records(&vec![json!("x".repeat(256 * 1024 - 2)); 9]).is_err());
        assert!(check_records(&[json!("x".repeat(256 * 1024))]).is_err());
        assert!(check_json(&json!({"a":["\0"]}), 1).is_err());
        assert!(check_json(&json!({"\n":"x"}), 1).is_err());
        assert!(check_correction(&json!({"sourceCreatedAt":"2024-02-29T12:00:00Z"})).is_ok());
        assert!(check_correction(&json!({"sourceCreatedAt":"2023-02-29T12:00:00Z"})).is_err());
        assert!(check_correction(&json!({"sourceModifiedAt":"2026-01-01 00:00:00Z"})).is_err());
        assert!(validate(Action::BatchRun, br#"{"expectedRevision":1,"limit":51}"#).is_err());
    }
}
