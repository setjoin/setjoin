//! Three-way merge of canonical v1 Notes bodies from the same authorized page.
//! Pass only the document. The codec rejects page envelopes and extra fields,
//! including owner-only mail_ref and import_origin data. Ink and canvas state
//! remain with their respective editors. This module performs no writes.
//!
//! V1 has no block IDs. Unchanged, unique blocks anchor insertions and deletions.
//! Between anchors, equal-length runs correspond by position. Ambiguous length
//! changes stay together. Paragraphs (including marks) and individual checklist
//! items (including checked state) are atomic.
#![forbid(unsafe_code)]

use crate::canonical::{
    search_text, validate_content, NotesError, CONTENT_BYTES_MAX, CONTENT_DEPTH_MAX,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConflictKind {
    OverlappingEdit,
    DeleteVsModify,
    ConcurrentInsert,
}

/// Positions refer to the preview. Replace `base.len()` nodes at this position
/// to resolve a hunk. Apply resolutions in reverse order to keep indices stable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConflictHunk {
    pub kind: ConflictKind,
    pub block_index: usize,
    /// Present only for a conflict inside a top-level taskList.
    pub item_index: Option<usize>,
    pub base: Vec<Value>,
    pub local: Vec<Value>,
    pub remote: Vec<Value>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PageMerge {
    /// Unresolved spans retain the base. Only a conflict-free result is final.
    pub content: Value,
    pub conflicts: Vec<ConflictHunk>,
}

/// Validate all three bodies before comparing them, even for identical inputs.
/// The merged body must independently fit the canonical node, byte and search limits.
pub fn merge_page(base: &Value, local: &Value, remote: &Value) -> Result<PageMerge, NotesError> {
    for body in [base, local, remote] {
        // The codec serializes before validating depth. Bound that work even
        // for a malformed, already decoded Value supplied by a Rust caller.
        let mut remaining = CONTENT_BYTES_MAX;
        preflight(body, 0, &mut remaining)?;
        validate_body(body)?;
    }

    let mut conflicts = Vec::new();
    let blocks = merge_sequence(
        children(base),
        children(local),
        children(remote),
        None,
        &mut conflicts,
    )?;
    let content = container("doc", blocks);
    validate_body(&content)?;
    Ok(PageMerge { content, conflicts })
}

fn validate_body(body: &Value) -> Result<(), NotesError> {
    validate_content(body)?;
    search_text(body)?;
    Ok(())
}

// Charge a lower bound on encoded bytes before the codec measures the exact
// representation. Each node can add an object and a content array, plus marks.
fn preflight(value: &Value, depth: usize, remaining: &mut usize) -> Result<(), NotesError> {
    if depth > 2 * CONTENT_DEPTH_MAX + 4 {
        return Err(NotesError::InvalidDocument);
    }
    *remaining = remaining
        .checked_sub(1)
        .ok_or(NotesError::DocumentTooLarge)?;
    match value {
        Value::Object(fields) => {
            for (key, child) in fields {
                *remaining = remaining
                    .checked_sub(key.len())
                    .ok_or(NotesError::DocumentTooLarge)?;
                preflight(child, depth + 1, remaining)?;
            }
        }
        Value::Array(values) => {
            for child in values {
                preflight(child, depth + 1, remaining)?;
            }
        }
        Value::String(text) => {
            *remaining = remaining
                .checked_sub(text.len())
                .ok_or(NotesError::DocumentTooLarge)?;
        }
        _ => {}
    }
    Ok(())
}

fn children(node: &Value) -> &[Value] {
    node.get("content")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn container(kind: &str, nodes: Vec<Value>) -> Value {
    Value::Object(serde_json::Map::from_iter([
        ("type".into(), Value::String(kind.into())),
        ("content".into(), Value::Array(nodes)),
    ]))
}

fn unique_positions(nodes: &[Value]) -> HashMap<&Value, Option<usize>> {
    let mut positions = HashMap::new();
    for (index, node) in nodes.iter().enumerate() {
        positions
            .entry(node)
            .and_modify(|p| *p = None)
            .or_insert(Some(index));
    }
    positions
}

// A gap has two edges so insertions can be compared separately from edits.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Edge {
    Before,
    After,
}

// Map unambiguous cuts in the base to branch offsets. Only look up hash
// keys, never iterate them to choose anchors.
fn boundaries(base: &[Value], side: &[Value]) -> BTreeMap<(usize, Edge), usize> {
    use Edge::{After, Before};

    let original = unique_positions(base);
    let changed = unique_positions(side);
    let anchors = base.iter().enumerate().filter_map(|(i, node)| {
        original.get(node).copied().flatten()?;
        Some((i, changed.get(node).copied().flatten()?))
    });

    let mut gaps = BTreeMap::new();
    let (mut prev_base, mut prev_side) = (0, 0);
    for (b, s) in anchors.chain(std::iter::once((base.len(), side.len()))) {
        if s < prev_side {
            // Crossing anchors indicate a move. Keep the sequence atomic.
            return BTreeMap::from([((0, Before), 0), ((base.len(), After), side.len())]);
        }
        gaps.insert((prev_base, Before), prev_side);
        gaps.insert((b, After), s);
        // Only split positional replacements and pure deletions. A larger
        // replacement may already contain the other branch's adjacent insert.
        if b > prev_base && (s == prev_side || b - prev_base == s - prev_side) {
            for offset in 0..(b - prev_base) {
                gaps.insert((prev_base + offset, After), (prev_side + offset).min(s));
                gaps.insert(
                    (prev_base + offset + 1, Before),
                    (prev_side + offset + 1).min(s),
                );
            }
        }
        prev_base = b + 1;
        prev_side = s + 1;
    }
    gaps
}

fn merge_sequence(
    base: &[Value],
    local: &[Value],
    remote: &[Value],
    checklist: Option<usize>,
    conflicts: &mut Vec<ConflictHunk>,
) -> Result<Vec<Value>, NotesError> {
    let mut out = Vec::new();
    let right = boundaries(base, remote);
    let (mut b, mut l, mut r) = (0, 0, 0);
    // Split only at boundaries both branches can locate.
    for ((end, edge), local_end) in boundaries(base, local) {
        let Some(&remote_end) = right.get(&(end, edge)) else {
            continue;
        };
        let before = base.get(b..end).ok_or(NotesError::InvalidDocument)?;
        let ours = local.get(l..local_end).ok_or(NotesError::InvalidDocument)?;
        let theirs = remote
            .get(r..remote_end)
            .ok_or(NotesError::InvalidDocument)?;
        merge_span(before, ours, theirs, checklist, &mut out, conflicts)?;
        (b, l, r) = (end, local_end, remote_end);
    }
    Ok(out)
}

fn merge_span(
    base: &[Value],
    local: &[Value],
    remote: &[Value],
    checklist: Option<usize>,
    out: &mut Vec<Value>,
    conflicts: &mut Vec<ConflictHunk>,
) -> Result<(), NotesError> {
    if local == remote || remote == base {
        out.extend_from_slice(local);
        return Ok(());
    }
    if local == base {
        out.extend_from_slice(remote);
        return Ok(());
    }
    if let (None, [b], [l], [r]) = (checklist, base, local, remote) {
        if [b, l, r]
            .iter()
            .all(|v| v.get("type").and_then(Value::as_str) == Some("taskList"))
        {
            let items = merge_sequence(
                children(b),
                children(l),
                children(r),
                Some(out.len()),
                conflicts,
            )?;
            out.push(container("taskList", items));
            return Ok(());
        }
    }

    let kind = if base.is_empty() {
        ConflictKind::ConcurrentInsert
    } else if local.len() < base.len() || remote.len() < base.len() {
        ConflictKind::DeleteVsModify
    } else {
        ConflictKind::OverlappingEdit
    };
    conflicts.push(ConflictHunk {
        kind,
        block_index: checklist.unwrap_or(out.len()),
        item_index: checklist.map(|_| out.len()),
        base: base.to_vec(),
        local: local.to_vec(),
        remote: remote.to_vec(),
    });
    out.extend_from_slice(base);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::{empty_document, CONTENT_NODES_MAX};
    use serde_json::json;

    fn doc(blocks: Vec<Value>) -> Value {
        json!({"type": "doc", "content": blocks})
    }

    fn text(s: &str) -> Value {
        json!({"type": "paragraph", "content": [{"type": "text", "text": s}]})
    }

    fn item(s: &str, checked: bool) -> Value {
        json!({"type": "taskItem", "attrs": {"checked": checked}, "content": [text(s)]})
    }

    fn tasks(items: Vec<Value>) -> Value {
        json!({"type": "taskList", "content": items})
    }

    fn clean(base: &Value, local: &Value, remote: &Value, expected: Value) {
        let result = PageMerge {
            content: expected,
            conflicts: vec![],
        };
        assert_eq!(merge_page(base, local, remote), Ok(result.clone()));
        assert_eq!(merge_page(base, remote, local), Ok(result));
    }

    #[test]
    fn disjoint_paragraphs_and_checklist_items_preserve_marks_and_checks() {
        let mut bold = text("Résumé");
        bold["content"][0]["marks"] = json!([{"type": "bold"}]);
        let list = |checked, label| tasks(vec![item("Send", checked), item(label, false)]);
        let base = doc(vec![text("Résumé"), list(false, "Draft"), text("End")]);
        let local = doc(vec![bold.clone(), list(true, "Draft"), text("End")]);
        let remote = doc(vec![text("Résumé"), list(false, "Review"), text("Done")]);
        clean(
            &base,
            &local,
            &remote,
            doc(vec![bold, list(true, "Review"), text("Done")]),
        );
    }

    #[test]
    fn insertions_and_deletions_do_not_shift_edits_onto_neighbors() {
        let base = doc(vec![text("a"), text("b"), text("c")]);
        let local = doc(vec![text("start"), text("a"), text("c")]);
        let remote = doc(vec![text("A"), text("b"), text("C")]);
        clean(
            &base,
            &local,
            &remote,
            doc(vec![text("start"), text("A"), text("C")]),
        );
        clean(
            &base,
            &doc(vec![text("a")]),
            &doc(vec![text("c")]),
            empty_document(),
        );
    }

    #[test]
    fn identical_changes_converge_and_one_sided_changes_round_trip() {
        let base = doc(vec![text("old"), text("unchanged")]);
        for version in [empty_document(), base.clone(), doc(vec![text("new")])] {
            clean(&base, &base, &version, version.clone());
            clean(&base, &version, &version, version.clone());
        }
    }

    #[test]
    fn typed_conflicts_keep_both_alternatives_and_independent_edits() -> Result<(), NotesError> {
        let base = doc(vec![text("a"), text("b"), text("c"), text("d")]);
        let local = doc(vec![text("a"), text("left"), text("d")]);
        let remote = doc(vec![text("A"), text("right"), text("C"), text("d")]);
        // The two adjacent local changes cannot be separated without an anchor.
        let merged = merge_page(&base, &local, &remote)?;
        assert_eq!(
            merged.content,
            doc(vec![text("A"), text("b"), text("c"), text("d")])
        );
        assert_eq!(
            merged.conflicts,
            vec![ConflictHunk {
                kind: ConflictKind::DeleteVsModify,
                block_index: 1,
                item_index: None,
                base: vec![text("b"), text("c")],
                local: vec![text("left")],
                remote: vec![text("right"), text("C")],
            }]
        );
        Ok(())
    }

    #[test]
    fn deletion_against_modification_is_symmetric() -> Result<(), NotesError> {
        let base = doc(vec![text("old")]);
        let edited = doc(vec![text("changed")]);
        let deleted = empty_document();
        for (local, remote) in [(&edited, &deleted), (&deleted, &edited)] {
            let merged = merge_page(&base, local, remote)?;
            assert_eq!(merged.content, base);
            assert_eq!(
                merged.conflicts,
                vec![ConflictHunk {
                    kind: ConflictKind::DeleteVsModify,
                    block_index: 0,
                    item_index: None,
                    base: vec![text("old")],
                    local: children(local).to_vec(),
                    remote: children(remote).to_vec(),
                }]
            );
        }
        Ok(())
    }

    #[test]
    fn overlap_hunks_follow_preview_order_including_checklist_items() -> Result<(), NotesError> {
        let original = item("task", false);
        let base = doc(vec![
            text("keep"),
            text("body"),
            tasks(vec![original.clone()]),
        ]);
        let local = doc(vec![
            text("prefix"),
            text("keep"),
            text("left"),
            tasks(vec![item("task", true)]),
        ]);
        let remote = doc(vec![
            text("keep"),
            text("right"),
            tasks(vec![item("changed", false)]),
        ]);
        let merged = merge_page(&base, &local, &remote)?;
        assert_eq!(
            merged.content,
            doc(vec![
                text("prefix"),
                text("keep"),
                text("body"),
                tasks(vec![original.clone()])
            ])
        );
        assert_eq!(
            merged.conflicts,
            vec![
                ConflictHunk {
                    kind: ConflictKind::OverlappingEdit,
                    block_index: 2,
                    item_index: None,
                    base: vec![text("body")],
                    local: vec![text("left")],
                    remote: vec![text("right")],
                },
                ConflictHunk {
                    kind: ConflictKind::OverlappingEdit,
                    block_index: 3,
                    item_index: Some(0),
                    base: vec![original],
                    local: vec![item("task", true)],
                    remote: vec![item("changed", false)],
                }
            ]
        );
        assert_eq!(merge_page(&base, &local, &remote)?, merged);
        Ok(())
    }

    #[test]
    fn inserts_in_one_gap_deduplicate_or_conflict() -> Result<(), NotesError> {
        let base = doc(vec![text("anchor")]);
        let local = doc(vec![text("a"), text("anchor")]);
        clean(&base, &local, &local, local.clone());
        let remote = doc(vec![text("b"), text("anchor")]);
        let merged = merge_page(&base, &local, &remote)?;
        assert_eq!(merged.content, base);
        assert_eq!(
            merged.conflicts,
            vec![ConflictHunk {
                kind: ConflictKind::ConcurrentInsert,
                block_index: 0,
                item_index: None,
                base: vec![],
                local: vec![text("a")],
                remote: vec![text("b")],
            }]
        );
        Ok(())
    }

    #[test]
    fn adjacent_replacement_cannot_duplicate_an_insert() -> Result<(), NotesError> {
        let base = doc(vec![text("old")]);
        let local = doc(vec![text("prefix"), text("old")]);
        let remote = doc(vec![text("prefix"), text("changed")]);
        let merged = merge_page(&base, &local, &remote)?;
        assert_eq!(merged.content, base);
        assert_eq!(merged.conflicts.len(), 1);
        assert_eq!(merged.conflicts[0].kind, ConflictKind::OverlappingEdit);
        Ok(())
    }

    #[test]
    fn repeated_blocks_and_moves_do_not_guess_identity() -> Result<(), NotesError> {
        let edited = doc(vec![text("a"), text("changed")]);
        for (base, branch) in [
            (doc(vec![text("a"), text("a")]), doc(vec![text("a")])),
            (
                doc(vec![text("a"), text("b")]),
                doc(vec![text("b"), text("a")]),
            ),
        ] {
            let result = merge_page(&base, &branch, &edited)?;
            assert_eq!(result.content, base);
            assert_eq!(result.conflicts.len(), 1);
        }
        Ok(())
    }

    #[test]
    fn private_fields_and_other_editors_never_enter_results_or_hunks() {
        let valid = doc(vec![text("mail_ref and import_origin are ordinary words")]);
        clean(&valid, &valid, &valid, valid.clone());
        for name in [
            "mail_ref",
            "mailRefs",
            "import_origin",
            "importOrigin",
            "ink",
            "canvas",
        ] {
            let mut envelope = valid.clone();
            envelope[name] = json!({"private": "source"});
            let mut nested = valid.clone();
            nested["content"][0]["content"][0][name] = json!("source");
            for bad in [envelope, nested, doc(vec![json!({"type": name})])] {
                let error = Err(NotesError::InvalidDocument);
                assert_eq!(merge_page(&bad, &valid, &valid), error);
                assert_eq!(merge_page(&valid, &bad, &valid), error);
                assert_eq!(merge_page(&valid, &valid, &bad), error);
                assert_eq!(merge_page(&bad, &bad, &bad), error);
            }
        }
    }

    #[test]
    fn node_limit_includes_root_and_combined_insertions() {
        let base = doc(vec![json!({"type":"paragraph", "content":[]})]);
        let blank = json!({"type":"paragraph"});
        let mut blocks = vec![blank.clone(); CONTENT_NODES_MAX - 2];
        blocks.extend_from_slice(children(&base));
        let local = doc(blocks);
        clean(&base, &local, &base, local.clone());
        let remote = doc(vec![children(&base)[0].clone(), blank.clone()]);
        assert_eq!(
            merge_page(&base, &local, &remote),
            Err(NotesError::DocumentTooLarge)
        );
        let oversized = doc(vec![blank; CONTENT_NODES_MAX]);
        assert_eq!(
            merge_page(&oversized, &base, &base),
            Err(NotesError::DocumentTooLarge)
        );
    }

    #[test]
    fn excessive_nesting_is_rejected_before_serialization() {
        let mut malformed = Value::Null;
        for _ in 0..100 {
            malformed = Value::Array(vec![malformed]);
        }
        assert_eq!(
            merge_page(&malformed, &empty_document(), &empty_document()),
            Err(NotesError::InvalidDocument)
        );
    }

    #[test]
    fn combined_text_must_still_fit_the_search_limit() {
        let large = text(&"a".repeat(18_000));
        let base = doc(vec![text("center")]);
        let local = doc(vec![large.clone(), large.clone(), text("center")]);
        let remote = doc(vec![text("center"), large.clone(), large]);
        clean(&base, &local, &base, local.clone());
        clean(&base, &remote, &base, remote.clone());
        assert_eq!(
            merge_page(&base, &local, &remote),
            Err(NotesError::DocumentTooLarge)
        );
    }

    #[test]
    fn byte_limit_counts_encoded_bytes_and_rechecks_combined_output() {
        // Each vertical tab takes six bytes in JSON and collapses in search.
        let large = text(&"\u{b}".repeat(12_000));
        let base = doc(vec![text("center")]);
        let local = doc(vec![large.clone(), large.clone(), text("center")]);
        let remote = doc(vec![text("center"), large.clone(), large.clone()]);
        clean(&base, &local, &base, local.clone());
        clean(&base, &remote, &base, remote.clone());
        let error = Err(NotesError::DocumentTooLarge);
        assert_eq!(merge_page(&base, &local, &remote), error);
        assert_eq!(merge_page(&base, &doc(vec![large; 4]), &base), error);
        assert_eq!(
            merge_page(
                &base,
                &base,
                &doc(vec![text(&"é".repeat(CONTENT_BYTES_MAX / 2))])
            ),
            error
        );
    }
}
