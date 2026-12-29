//! In-memory admission for comparing two stored v1 page bodies. Bind the
//! tenant, notebook ACL version and live access to the verified reader on
//! every call. Never reuse a result after a grant, session or lock change.
//! Page envelopes, mail, attachments and owner annotations stay out of the diff.
#![forbid(unsafe_code)]

use crate::canonical::{self, NotesError, CONTENT_BYTES_MAX};
use crate::conflict_merge_plan::PageScope;
pub use crate::conflict_merge_plan::MAX_BLOCKS;
use crate::notes_workspace_facade::MAX_GRANTS;
use crate::recovery::{Grants, LiveAccess, PageId, Protection};
use serde_json::Value;
use setjoin_contracts::json::parse_json;
use std::collections::HashMap;

/// Both encoded bodies together may occupy one canonical page budget.
pub const MAX_DIFF_BYTES: usize = CONTENT_BYTES_MAX;
/// Inclusive dynamic programming cell budget, including the empty prefixes.
pub const MAX_DIFF_STEPS: usize = 65_536;
pub const MAX_EDIT_DISTANCE: usize = 128;

#[derive(Clone, Copy)]
pub struct DiffRevision<'a> {
    pub scope: PageScope,
    pub revision: i64,
    pub acl_version: i64,
    pub grants: &'a Grants,
    /// Fresh decision for this revision. Missing or revoked access is None.
    pub protection: Option<Protection>,
    pub content_json: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiffError {
    Unavailable,
    InvalidHistory,
    InvalidContent(NotesError),
    ByteLimit,
    BlockLimit,
    StepLimit,
    EditLimit,
}

/// Counts only. No partial comparison or content is returned on rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiffStats {
    pub bytes: usize,
    /// Diff units after grouping nested content into its containing item.
    pub before_blocks: usize,
    pub after_blocks: usize,
    pub steps: usize,
    pub edit_distance: usize,
}

fn unlocked(protection: Protection, actor: i64) -> bool {
    protection == Protection::Open || protection == Protection::UnlockedFor(actor)
}

fn authorize(
    tenant_id: i64,
    acl_version: i64,
    live: &LiveAccess,
    revisions: [DiffRevision<'_>; 2],
) -> Result<(), DiffError> {
    let key = live.key;
    let page_id = match key.page {
        PageId::PrivateOriginal(id) | PageId::SharedCopy(id) => id,
    };
    if tenant_id <= 0
        || key.owner <= 0
        || key.section == [0; 16]
        || page_id == [0; 16]
        || live.actor <= 0
        || !unlocked(live.protection, live.actor)
        || acl_version < 0
        || live.grants.len() > MAX_GRANTS
        || (!live.grants.is_empty()
            && (acl_version == 0 || matches!(key.page, PageId::PrivateOriginal(_))))
        || live.grants.keys().any(|&id| id <= 0 || id == key.owner)
        || (live.actor != key.owner && !live.grants.contains_key(&live.actor))
    {
        return Err(DiffError::Unavailable);
    }

    // Compare both to the live target, including the page's copy variant.
    // Equal roles alone cannot distinguish revocation followed by regrant.
    let scope = PageScope { tenant_id, key };
    for revision in revisions {
        if revision.scope != scope
            || revision.acl_version != acl_version
            || !revision.protection.is_some_and(|p| unlocked(p, live.actor))
            || revision.grants.len() > MAX_GRANTS
            || revision.grants != &live.grants
        {
            return Err(DiffError::Unavailable);
        }
    }
    Ok(())
}

fn decode(bytes: &[u8]) -> Result<Value, NotesError> {
    let body = parse_json(bytes).map_err(|_| NotesError::InvalidDocument)?;
    canonical::validate_content(&body)?;
    canonical::search_text(&body)?;
    Ok(body)
}

#[derive(Hash, Eq, PartialEq)]
enum Block<'a> {
    Node(&'a Value),
    ListHeader(&'a str, Option<&'a Value>),
}

// The v1 codec has already bounded depth and requires a paragraph in every
// list item. Charge all paragraphs and list headers before grouping items,
// so nested lists cannot hide blocks inside a single comparison unit.
fn charge_blocks(nodes: &[Value], remaining: &mut usize) -> Result<(), DiffError> {
    for node in nodes {
        let kind = node.get("type").and_then(Value::as_str);
        if matches!(
            kind,
            Some("paragraph" | "bulletList" | "orderedList" | "taskList")
        ) {
            *remaining = remaining.checked_sub(1).ok_or(DiffError::BlockLimit)?;
        }
        if let Some(children) = node.get("content").and_then(Value::as_array) {
            charge_blocks(children, remaining)?;
        }
    }
    Ok(())
}

// Each top-level list contributes a header and one block per item. Nested
// content, marks and checked state belong to the item they modify.
fn blocks(body: &Value) -> Result<Vec<Block<'_>>, DiffError> {
    let invalid = DiffError::InvalidContent(NotesError::InvalidDocument);
    let nodes = body
        .get("content")
        .and_then(Value::as_array)
        .ok_or(invalid)?;
    let mut remaining = MAX_BLOCKS;
    charge_blocks(nodes, &mut remaining)?;
    let mut result = Vec::with_capacity(nodes.len());
    for node in nodes {
        let kind = node.get("type").and_then(Value::as_str).ok_or(invalid)?;
        if matches!(kind, "taskList" | "bulletList" | "orderedList") {
            result.push(Block::ListHeader(kind, node.get("attrs")));
            if let Some(items) = node.get("content").and_then(Value::as_array) {
                result.extend(items.iter().map(Block::Node));
            }
        } else {
            result.push(Block::Node(node));
        }
    }
    Ok(result)
}

// Intern by full equality across both bodies. No cell re-scans a long text
// run or treats a hash collision as an unchanged block.
fn intern<'a>(blocks: Vec<Block<'a>>, ids: &mut HashMap<Block<'a>, usize>) -> Vec<usize> {
    blocks
        .into_iter()
        .map(|block| {
            let next = ids.len();
            *ids.entry(block).or_insert(next)
        })
        .collect()
}

fn distance(before: &[usize], after: &[usize]) -> Result<usize, DiffError> {
    let mut row: Vec<_> = (0..=after.len()).collect();
    for left in before {
        let (first, cells) = row.split_first_mut().ok_or(DiffError::StepLimit)?;
        let mut diagonal = *first;
        *first = first.checked_add(1).ok_or(DiffError::StepLimit)?;
        let mut previous = *first;
        for (right, cell) in after.iter().zip(cells) {
            let above = *cell;
            *cell = if left == right {
                diagonal
            } else {
                diagonal
                    .min(previous)
                    .min(above)
                    .checked_add(1)
                    .ok_or(DiffError::StepLimit)?
            };
            diagonal = above;
            previous = *cell;
        }
    }
    row.last()
        .copied()
        .filter(|&n| n <= MAX_EDIT_DISTANCE)
        .ok_or(DiffError::EditLimit)
}

/// Admit an increasing revision pair, allowing gaps. Charge both inputs even
/// for identical bodies. Each block insertion, deletion or replacement costs
/// one edit. The step limit bounds the entire matrix before any cell is visited.
pub fn admit_version_diff(
    tenant_id: i64,
    acl_version: i64,
    live: &LiveAccess,
    before: DiffRevision<'_>,
    after: DiffRevision<'_>,
) -> Result<DiffStats, DiffError> {
    authorize(tenant_id, acl_version, live, [before, after])?;
    if before.revision <= 0 || after.revision <= before.revision {
        return Err(DiffError::InvalidHistory);
    }
    let bytes = before
        .content_json
        .len()
        .checked_add(after.content_json.len())
        .filter(|&size| size <= MAX_DIFF_BYTES)
        .ok_or(DiffError::ByteLimit)?;
    let old = decode(before.content_json).map_err(DiffError::InvalidContent)?;
    let new = decode(after.content_json).map_err(DiffError::InvalidContent)?;
    let left = blocks(&old)?;
    let right = blocks(&new)?;
    let rows = left.len().checked_add(1).ok_or(DiffError::StepLimit)?;
    let columns = right.len().checked_add(1).ok_or(DiffError::StepLimit)?;
    let steps = rows
        .checked_mul(columns)
        .filter(|&n| n <= MAX_DIFF_STEPS)
        .ok_or(DiffError::StepLimit)?;
    if left.len().abs_diff(right.len()) > MAX_EDIT_DISTANCE {
        return Err(DiffError::EditLimit);
    }
    let mut ids = HashMap::new();
    let before = intern(left, &mut ids);
    let after = intern(right, &mut ids);
    Ok(DiffStats {
        bytes,
        before_blocks: before.len(),
        after_blocks: after.len(),
        steps,
        edit_distance: distance(&before, &after)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::{PageKey, Policy, Role};
    use serde_json::json;
    use DiffError::{BlockLimit, ByteLimit, EditLimit, InvalidHistory, StepLimit, Unavailable};

    const EMPTY: &[u8] = br#"{"type":"doc","content":[]}"#;
    const TENANT: i64 = 3;
    const ACL: i64 = 6;
    const OWNER: i64 = 7;
    const READER: i64 = 9;
    const PAGE: [u8; 16] = [1; 16];

    fn shared() -> LiveAccess {
        LiveAccess {
            key: PageKey {
                owner: OWNER,
                section: [2; 16],
                page: PageId::SharedCopy(PAGE),
            },
            actor: READER,
            protection: Protection::Open,
            grants: [(READER, Role::Reader)].into(),
            policy: Policy::Clear,
            readable_mail: Default::default(),
        }
    }

    fn revision<'a>(live: &'a LiveAccess, revision: i64, body: &'a [u8]) -> DiffRevision<'a> {
        DiffRevision {
            scope: PageScope {
                tenant_id: TENANT,
                key: live.key,
            },
            revision,
            acl_version: ACL,
            grants: &live.grants,
            protection: Some(Protection::Open),
            content_json: body,
        }
    }

    fn compare(left: &[u8], right: &[u8]) -> Result<DiffStats, DiffError> {
        let live = shared();
        admit_version_diff(
            TENANT,
            ACL,
            &live,
            revision(&live, 2, left),
            revision(&live, 5, right),
        )
    }

    fn paragraphs(count: usize, text: &str) -> Vec<u8> {
        let node = json!({"type":"paragraph","content":[{"type":"text","text":text}]});
        json!({"type":"doc","content":vec![node; count]})
            .to_string()
            .into_bytes()
    }

    #[test]
    fn reader_and_private_owner_can_compare_only_with_live_access() {
        let mut live = shared();
        let mut old = revision(&live, 1, EMPTY);
        old.protection = Some(Protection::UnlockedFor(READER));
        let new = revision(&live, 3, EMPTY);
        let mut current = shared();
        current.protection = Protection::UnlockedFor(READER);
        assert!(admit_version_diff(TENANT, ACL, &current, old, new).is_ok());
        for protection in [Protection::Locked, Protection::UnlockedFor(OWNER)] {
            current.protection = protection;
            assert_eq!(
                admit_version_diff(TENANT, ACL, &current, old, new),
                Err(Unavailable)
            );
        }
        current.protection = Protection::Open;
        current.grants.clear();
        assert_eq!(
            admit_version_diff(TENANT, ACL, &current, old, new),
            Err(Unavailable)
        );

        live.key.page = PageId::PrivateOriginal(PAGE);
        live.actor = OWNER;
        let check = |live: &LiveAccess| {
            let old = DiffRevision {
                acl_version: 0,
                ..revision(live, 1, EMPTY)
            };
            let new = DiffRevision { revision: 3, ..old };
            admit_version_diff(TENANT, 0, live, old, new)
        };
        assert_eq!(check(&live), Err(Unavailable));
        live.grants.clear();
        assert_eq!(check(&live).map(|s| s.edit_distance), Ok(0));
        live.actor = READER;
        assert_eq!(check(&live), Err(Unavailable));
    }

    #[test]
    fn either_side_denies_before_content_or_size_checks() {
        let live = shared();
        let huge = vec![0; MAX_DIFF_BYTES + 1];
        let input = revision(&live, 1, &huge);
        let mut other_tenant = input;
        other_tenant.scope.tenant_id += 1;
        let mut other_owner = input;
        other_owner.scope.key.owner += 1;
        let mut other_section = input;
        other_section.scope.key.section = [3; 16];
        let mut other_copy = input;
        other_copy.scope.key.page = PageId::SharedCopy([4; 16]);
        let mut original = input;
        original.scope.key.page = PageId::PrivateOriginal(PAGE);
        let changed = [(READER, Role::Editor)].into();
        let expanded = [(READER, Role::Reader), (10, Role::Reader)].into();
        let revoked = Grants::new();
        for denied in [
            other_tenant,
            other_owner,
            other_section,
            other_copy,
            original,
            DiffRevision {
                acl_version: ACL - 1,
                ..input
            },
            DiffRevision {
                grants: &changed,
                ..input
            },
            DiffRevision {
                grants: &expanded,
                ..input
            },
            DiffRevision {
                grants: &revoked,
                ..input
            },
            DiffRevision {
                protection: None,
                ..input
            },
            DiffRevision {
                protection: Some(Protection::Locked),
                ..input
            },
            DiffRevision {
                protection: Some(Protection::UnlockedFor(OWNER)),
                ..input
            },
        ] {
            let old = revision(&live, 1, b"invalid");
            let new = revision(&live, 2, EMPTY);
            assert_eq!(
                admit_version_diff(TENANT, ACL, &live, denied, new),
                Err(Unavailable)
            );
            let denied_new = DiffRevision {
                revision: 2,
                ..denied
            };
            assert_eq!(
                admit_version_diff(TENANT, ACL, &live, old, denied_new),
                Err(Unavailable)
            );
            assert_eq!(
                admit_version_diff(TENANT, ACL, &live, denied, denied_new),
                Err(Unavailable)
            );
        }
    }

    #[test]
    fn invalid_live_identity_and_malformed_or_oversized_acl_fail_closed() {
        let check = |live: &LiveAccess| {
            admit_version_diff(
                TENANT,
                ACL,
                live,
                revision(live, 1, EMPTY),
                revision(live, 2, EMPTY),
            )
        };
        let mut live = shared();
        live.actor = 0;
        assert_eq!(check(&live), Err(Unavailable));
        live.actor = OWNER;
        live.grants.insert(OWNER, Role::Editor);
        assert_eq!(check(&live), Err(Unavailable));
        live.grants = [(0, Role::Reader)].into();
        assert_eq!(check(&live), Err(Unavailable));
        live.grants = (100..)
            .take(MAX_GRANTS)
            .map(|id| (id, Role::Reader))
            .collect();
        assert!(check(&live).is_ok());
        live.grants.insert(READER, Role::Reader);
        assert_eq!(check(&live), Err(Unavailable));
        live.grants.clear();
        live.key.section = [0; 16];
        assert_eq!(check(&live), Err(Unavailable));
        live.key.section = [2; 16];
        live.key.page = PageId::SharedCopy([0; 16]);
        assert_eq!(check(&live), Err(Unavailable));
    }

    #[test]
    fn only_distinct_ordered_revisions_and_strict_bodies_are_admitted() {
        let live = shared();
        for (a, b) in [(0, 1), (1, 1), (2, 1), (1, -1)] {
            assert_eq!(
                admit_version_diff(
                    TENANT,
                    ACL,
                    &live,
                    revision(&live, a, EMPTY),
                    revision(&live, b, EMPTY)
                ),
                Err(InvalidHistory)
            );
        }
        for bad in [
            br#"{"type":"doc","content":[],"mail_refs":[]}"#.as_slice(),
            br#"{"type":"doc","content":[],"content":[]}"#,
            br#"{"type":"doc","content":[]}{}"#,
        ] {
            let expected = Err(DiffError::InvalidContent(NotesError::InvalidDocument));
            assert_eq!(compare(bad, EMPTY), expected);
            assert_eq!(compare(EMPTY, bad), expected);
            assert_eq!(compare(bad, bad), expected);
        }
    }

    #[test]
    fn charges_combined_encoded_bytes_even_for_identical_documents() {
        let mut body = EMPTY.to_vec();
        body.resize(MAX_DIFF_BYTES / 2, b' ');
        assert_eq!(compare(&body, &body).map(|s| s.bytes), Ok(MAX_DIFF_BYTES));
        let mut extra = body.clone();
        extra.push(b' ');
        assert_eq!(compare(&extra, &body), Err(ByteLimit));
        assert_eq!(compare(&body, &extra), Err(ByteLimit));
    }

    #[test]
    fn list_items_cannot_bypass_per_revision_block_cap() {
        let item = json!({"type":"taskItem","content":[{"type":"paragraph"}]});
        let list = |n| {
            json!({"type":"doc","content":[{"type":"taskList","content":vec![item.clone(); n]}]})
                .to_string()
                .into_bytes()
        };
        let empty_list = br#"{"type":"doc","content":[{"type":"taskList"}]}"#;
        assert_eq!(
            compare(empty_list, &list(0)).map(|s| s.edit_distance),
            Ok(0)
        );
        assert_eq!(
            compare(empty_list, &list(MAX_EDIT_DISTANCE)).map(|s| s.edit_distance),
            Ok(MAX_EDIT_DISTANCE)
        );
        assert_eq!(
            compare(empty_list, &list(MAX_EDIT_DISTANCE + 1)),
            Err(EditLimit)
        );
        assert_eq!(compare(EMPTY, &list(MAX_BLOCKS - 1)), Err(EditLimit));
        assert_eq!(compare(EMPTY, &list(MAX_BLOCKS)), Err(BlockLimit));
        assert_eq!(
            compare(&paragraphs(MAX_BLOCKS + 1, "a"), EMPTY),
            Err(BlockLimit)
        );
    }

    #[test]
    fn nested_items_are_charged_before_grouping() {
        let nested = |n| {
            let item = json!({"type":"listItem","content":[{"type":"paragraph"}]});
            let inner = json!({"type":"bulletList","content":vec![item; n]});
            let outer = json!({"type":"listItem","content":[{"type":"paragraph"},inner]});
            json!({"type":"doc","content":[{"type":"orderedList","content":[outer]}]})
                .to_string()
                .into_bytes()
        };
        assert_eq!(
            compare(EMPTY, &nested(MAX_BLOCKS - 3)).map(|s| s.after_blocks),
            Ok(2)
        );
        assert_eq!(compare(EMPTY, &nested(MAX_BLOCKS - 2)), Err(BlockLimit));
    }

    #[test]
    fn step_budget_includes_empty_prefixes_and_identical_blocks() {
        let at = paragraphs(255, "a");
        assert_eq!(compare(&at, &at).map(|s| s.steps), Ok(MAX_DIFF_STEPS));
        assert_eq!(compare(&at, &paragraphs(256, "a")), Err(StepLimit));
    }

    #[test]
    fn exact_edit_cap_applies_to_substitutions_and_length_difference() {
        let at = paragraphs(MAX_EDIT_DISTANCE, "a");
        let over = paragraphs(MAX_EDIT_DISTANCE + 1, "a");
        assert_eq!(
            compare(&at, EMPTY).map(|s| s.edit_distance),
            Ok(MAX_EDIT_DISTANCE)
        );
        assert_eq!(compare(EMPTY, &over), Err(EditLimit));
        let changed = paragraphs(MAX_EDIT_DISTANCE, "b");
        assert_eq!(
            compare(&at, &changed).map(|s| s.edit_distance),
            Ok(MAX_EDIT_DISTANCE)
        );
        assert_eq!(
            compare(&over, &paragraphs(MAX_EDIT_DISTANCE + 1, "b")),
            Err(EditLimit)
        );
    }

    #[test]
    fn shifted_runs_and_checklist_changes_count_once() {
        let body = |checked, prefix| {
            let mut nodes = vec![json!({"type":"taskList","content":[{
                "type":"taskItem","attrs":{"checked":checked},"content":[{"type":"paragraph"}]
            }]})];
            if prefix {
                nodes.insert(0, json!({"type":"paragraph"}));
            }
            json!({"type":"doc","content":nodes})
                .to_string()
                .into_bytes()
        };
        let old = body(false, false);
        let inserted = body(false, true);
        assert_eq!(compare(&old, &inserted).map(|s| s.edit_distance), Ok(1));
        assert_eq!(compare(&inserted, &old).map(|s| s.edit_distance), Ok(1));
        let new = body(true, true);
        assert_eq!(
            compare(&old, &new),
            Ok(DiffStats {
                bytes: old.len() + new.len(),
                before_blocks: 2,
                after_blocks: 3,
                steps: 12,
                edit_distance: 2,
            })
        );
    }
}
