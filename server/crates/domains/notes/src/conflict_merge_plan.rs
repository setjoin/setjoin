//! Pure reconnect planning for one page. Bind the tenant and live access to the
//! verified principal and load both snapshots from trusted history. Keep the
//! offline edit until a reducer confirms the write. Recheck grants and the
//! expected head at commit, and replan if either changed.
//!
//! Only page-save fields participate. Personal tags, mail references, attachments
//! and import metadata stay at their sources, even for an owner editing a shared
//! copy. Never flatten owner annotations into page categories or the v1 body.
#![forbid(unsafe_code)]

use crate::canonical::{
    self, NotesError, CATEGORY_LEN_MAX, CATEGORY_MAX, CONTENT_BYTES_MAX, TITLE_MAX,
};
use crate::notes_workspace_facade::MAX_GRANTS;
use crate::page_merge::{merge_page, ConflictKind};
use crate::recovery::{
    Grants, LiveAccess, PageId, PageKey, Policy, Protection, RecoveryError, Role,
};
use serde_json::Value;
use setjoin_contracts::json::parse_json;

/// Additional limits on concurrent body diffs. Count both top-level blocks
/// and individually mergeable checklist items. One-sided edits need no diff.
pub const MAX_BLOCKS: usize = 512;
pub const MAX_DIFF_BLOCKS: usize = 1_024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageScope {
    pub tenant_id: i64,
    pub key: PageKey,
}

/// Canonical page fields only. The strict decoder rejects embedded envelopes
/// and duplicate keys before comparing even identical versions.
#[derive(Clone, Copy)]
pub struct PageFields<'a> {
    pub title: &'a str,
    pub content_json: &'a [u8],
    pub categories: &'a [String],
    pub color: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub struct StoredPage<'a> {
    pub scope: PageScope,
    pub revision: i64,
    pub deleted: bool,
    pub grants: &'a Grants,
    pub policy: Policy,
    pub fields: PageFields<'a>,
}

#[derive(Clone, Copy)]
pub struct OfflineEdit<'a> {
    pub scope: PageScope,
    pub actor: i64,
    pub base_revision: i64,
    pub fields: PageFields<'a>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct PlannedPage {
    pub title: String,
    pub content: Value,
    pub categories: Vec<String>,
    pub color: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Provenance {
    /// For a conflict copy this is the original page, including its owner,
    /// section and visibility. A new ID is assigned only at commit.
    pub source: PageScope,
    pub actor: i64,
    pub base_revision: i64,
    pub expected_head: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConflictReason {
    Title,
    Categories,
    Color,
    Body(ConflictKind),
    DiffLimit,
    MergedDocumentRejected(NotesError),
}

#[derive(Debug, Eq, PartialEq)]
pub enum MergeAction {
    KeepHead,
    Save(PlannedPage),
    /// Leave the head untouched. Create a sibling under the same owner and
    /// access scope with the entire local page and the first conflict reason.
    ConflictCopy {
        local: PlannedPage,
        reason: ConflictReason,
    },
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct MergePlan {
    pub provenance: Provenance,
    pub action: MergeAction,
}

fn authorize(
    scope: PageScope,
    access: &LiveAccess,
    base: StoredPage<'_>,
    local: OfflineEdit<'_>,
    head: StoredPage<'_>,
) -> Result<(), RecoveryError> {
    let key = scope.key;
    let page_id = match key.page {
        PageId::PrivateOriginal(id) | PageId::SharedCopy(id) => id,
    };
    let unlocked = access.protection == Protection::Open
        || access.protection == Protection::UnlockedFor(access.actor);
    // Mail grants are deliberately never consulted, counted or copied.
    if scope.tenant_id <= 0
        || key.owner <= 0
        || key.section == [0; 16]
        || page_id == [0; 16]
        || access.actor <= 0
        || access.actor != local.actor
        || base.scope != scope
        || local.scope != scope
        || head.scope != scope
        || base.deleted
        || head.deleted
        || !unlocked
    {
        return Err(RecoveryError::Unavailable);
    }

    for grants in [&access.grants, base.grants, head.grants] {
        if grants.len() > MAX_GRANTS
            || (matches!(key.page, PageId::PrivateOriginal(_)) && !grants.is_empty())
            || grants.keys().any(|&id| id <= 0 || id == key.owner)
            || (access.actor != key.owner && grants.get(&access.actor) != Some(&Role::Editor))
        {
            return Err(RecoveryError::Unavailable);
        }
    }
    // Replaying old text to a newly granted reader can expose removed content.
    for (id, role) in &access.grants {
        if base.grants.get(id) < Some(role) || head.grants.get(id) < Some(role) {
            return Err(RecoveryError::AccessExpansion);
        }
    }
    for policy in [access.policy, base.policy, head.policy] {
        if policy != Policy::Clear {
            return Err(RecoveryError::PolicyBlocked(policy));
        }
    }
    if base.revision <= 0 || local.base_revision != base.revision || head.revision < base.revision {
        return Err(RecoveryError::StaleRevision);
    }
    Ok(())
}

impl PageFields<'_> {
    pub(crate) fn decode(self) -> Result<PlannedPage, NotesError> {
        if self.content_json.len() > CONTENT_BYTES_MAX
            || self.title.len() > TITLE_MAX * 4
            || self.categories.len() > CATEGORY_MAX
            || self
                .categories
                .iter()
                .any(|tag| tag.len() > CATEGORY_LEN_MAX * 4)
        {
            return Err(NotesError::DocumentTooLarge);
        }
        // Refuse a lossy normalization (including deduplication) so a copy
        // always carries the exact logical fields submitted by the editor.
        let title = canonical::normalize_title(self.title)?;
        if title != self.title {
            return Err(NotesError::InvalidTitle);
        }
        let categories = canonical::normalize_categories(self.categories)?;
        if categories != self.categories {
            return Err(NotesError::InvalidCategory);
        }
        let color = canonical::validate_color(self.color)?;
        let content = parse_json(self.content_json).map_err(|_| NotesError::InvalidDocument)?;
        canonical::validate_content(&content)?;
        canonical::search_text(&content)?;
        Ok(PlannedPage {
            title,
            content,
            categories,
            color,
        })
    }
}

fn blocks(body: &Value) -> Option<usize> {
    let nodes = body.get("content")?.as_array()?;
    let mut count = nodes.len();
    for node in nodes {
        if node.get("type").and_then(Value::as_str) == Some("taskList") {
            let items = node
                .get("content")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            count = count.checked_add(items)?;
        }
    }
    (count <= MAX_BLOCKS).then_some(count)
}

fn choose<'a, T: Eq>(base: &T, local: &'a T, head: &'a T) -> Option<&'a T> {
    if local == base || local == head {
        Some(head)
    } else if head == base {
        Some(local)
    } else {
        None
    }
}

fn merge_body(base: &Value, local: &Value, head: &Value) -> Result<Value, ConflictReason> {
    if let Some(body) = choose(base, local, head) {
        return Ok(body.clone());
    }
    let mut remaining = MAX_DIFF_BLOCKS;
    for body in [base, local, head] {
        remaining = remaining
            .checked_sub(blocks(body).ok_or(ConflictReason::DiffLimit)?)
            .ok_or(ConflictReason::DiffLimit)?;
    }
    // Each input passed the codec independently. A combined preview can
    // still exceed the node, encoded byte or derived search-text ceiling.
    let merged = merge_page(base, local, head).map_err(ConflictReason::MergedDocumentRejected)?;
    if let Some(hunk) = merged.conflicts.first() {
        return Err(ConflictReason::Body(hunk.kind));
    }
    blocks(&merged.content).ok_or(ConflictReason::DiffLimit)?;
    Ok(merged.content)
}

fn reconcile(
    base: &PlannedPage,
    local: &PlannedPage,
    head: &PlannedPage,
) -> Result<PlannedPage, ConflictReason> {
    // Category order is visible. Treat the list atomically so a union
    // cannot bring back a category removed by the other editor.
    let title = choose(&base.title, &local.title, &head.title).ok_or(ConflictReason::Title)?;
    let categories = choose(&base.categories, &local.categories, &head.categories)
        .ok_or(ConflictReason::Categories)?;
    let color = choose(&base.color, &local.color, &head.color).ok_or(ConflictReason::Color)?;
    let content = merge_body(&base.content, &local.content, &head.content)?;
    Ok(PlannedPage {
        title: title.clone(),
        content,
        categories: categories.clone(),
        color: color.clone(),
    })
}

/// Plan against the current head, using the exact revision the offline editor
/// started from. Errors authorize no write. Retain the draft for recovery.
pub fn plan_merge(
    tenant_id: i64,
    access: &LiveAccess,
    base: StoredPage<'_>,
    local: OfflineEdit<'_>,
    head: StoredPage<'_>,
) -> Result<MergePlan, RecoveryError> {
    let source = PageScope {
        tenant_id,
        key: access.key,
    };
    authorize(source, access, base, local, head)?;
    let provenance = Provenance {
        source,
        actor: access.actor,
        base_revision: base.revision,
        expected_head: head.revision,
    };
    let base_page = base
        .fields
        .decode()
        .map_err(RecoveryError::InvalidContent)?;
    let head_page = head
        .fields
        .decode()
        .map_err(RecoveryError::InvalidContent)?;
    if base.revision == head.revision && (base_page != head_page || base.grants != head.grants) {
        return Err(RecoveryError::InvalidHistory);
    }
    let local_page = local
        .fields
        .decode()
        .map_err(RecoveryError::InvalidContent)?;
    let action = match reconcile(&base_page, &local_page, &head_page) {
        Ok(page) if page == head_page => MergeAction::KeepHead,
        Ok(page) => {
            head.revision
                .checked_add(1)
                .ok_or(RecoveryError::RevisionOverflow)?;
            MergeAction::Save(page)
        }
        Err(reason) => MergeAction::ConflictCopy {
            local: local_page,
            reason,
        },
    };
    Ok(MergePlan { provenance, action })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TENANT: i64 = 3;
    const OWNER: i64 = 7;
    const EDITOR: i64 = 9;
    const ID: [u8; 16] = [1; 16];

    fn access(page: PageId) -> LiveAccess {
        let shared = matches!(page, PageId::SharedCopy(_));
        LiveAccess {
            key: PageKey {
                owner: OWNER,
                section: [2; 16],
                page,
            },
            actor: if shared { EDITOR } else { OWNER },
            protection: Protection::Open,
            grants: if shared {
                [(EDITOR, Role::Editor)].into()
            } else {
                Grants::new()
            },
            policy: Policy::Clear,
            readable_mail: Default::default(),
        }
    }

    fn doc(lines: &[&str]) -> Vec<u8> {
        let blocks: Vec<_> = lines
            .iter()
            .map(|text| json!({"type":"paragraph","content":[{"type":"text","text":text}]}))
            .collect();
        json!({"type":"doc","content":blocks})
            .to_string()
            .into_bytes()
    }

    fn inputs<'a>(
        access: &'a LiveAccess,
        base: &'a [u8],
        local: &'a [u8],
        head: &'a [u8],
    ) -> (StoredPage<'a>, OfflineEdit<'a>, StoredPage<'a>) {
        let scope = PageScope {
            tenant_id: TENANT,
            key: access.key,
        };
        let fields = PageFields {
            title: "Notes",
            content_json: base,
            categories: &[],
            color: None,
        };
        let stored = StoredPage {
            scope,
            revision: 4,
            deleted: false,
            grants: &access.grants,
            policy: Policy::Clear,
            fields,
        };
        (
            stored,
            OfflineEdit {
                scope,
                actor: access.actor,
                base_revision: stored.revision,
                fields: PageFields {
                    content_json: local,
                    ..fields
                },
            },
            StoredPage {
                revision: 7,
                fields: PageFields {
                    content_json: head,
                    ..fields
                },
                ..stored
            },
        )
    }

    fn action(base: &[u8], local: &[u8], head: &[u8]) -> MergeAction {
        let live = access(PageId::PrivateOriginal(ID));
        let (base, local, head) = inputs(&live, base, local, head);
        plan_merge(TENANT, &live, base, local, head).unwrap().action
    }

    #[test]
    fn unchanged_convergent_and_one_sided_edits() {
        let old = doc(&["old"]);
        let new = doc(&["new"]);
        assert_eq!(action(&old, &old, &new), MergeAction::KeepHead);
        assert_eq!(action(&old, &new, &new), MergeAction::KeepHead);
        let live = access(PageId::PrivateOriginal(ID));
        let (base, local, head) = inputs(&live, &old, &new, &old);
        for current in [base, head] {
            let plan = plan_merge(TENANT, &live, base, local, current).unwrap();
            assert_eq!(plan.provenance.expected_head, current.revision);
            assert_eq!(
                plan.action,
                MergeAction::Save(local.fields.decode().unwrap())
            );
        }
    }

    #[test]
    fn disjoint_blocks_and_fields_merge_against_head() {
        let live = access(PageId::SharedCopy(ID));
        let old = doc(&["a", "b"]);
        let ours = doc(&["A", "b"]);
        let theirs = doc(&["a", "B"]);
        let tags = ["review".to_owned()];
        let (base, mut local, mut head) = inputs(&live, &old, &ours, &theirs);
        local.fields.title = "Draft";
        head.fields.categories = &tags;
        head.fields.color = Some("blue");
        let plan = plan_merge(TENANT, &live, base, local, head).unwrap();
        assert_eq!(
            plan.action,
            MergeAction::Save(PlannedPage {
                title: "Draft".into(),
                content: parse_json(&doc(&["A", "B"])).unwrap(),
                categories: tags.to_vec(),
                color: Some("blue".into()),
            })
        );
        assert_eq!(plan.provenance.expected_head, 7);
    }

    #[test]
    fn shared_conflict_keeps_complete_local_page_and_original_owner() {
        let mut live = access(PageId::SharedCopy(ID));
        live.readable_mail = (1..=300_u128).map(u128::to_be_bytes).collect();
        let old = doc(&["a", "b", "c"]);
        let ours = doc(&["left", "offline", "c"]);
        let theirs = doc(&["right", "b", "online"]);
        let tags = ["team".to_owned()];
        let (base, mut local, mut head) = inputs(&live, &old, &ours, &theirs);
        local.fields.categories = &tags;
        head.fields.title = "Server title";
        let plan = plan_merge(TENANT, &live, base, local, head).unwrap();
        assert_eq!(plan, plan_merge(TENANT, &live, base, local, head).unwrap());
        assert_eq!(
            plan.provenance,
            Provenance {
                source: PageScope {
                    tenant_id: TENANT,
                    key: live.key
                },
                actor: EDITOR,
                base_revision: 4,
                expected_head: 7,
            }
        );
        assert_eq!(plan.provenance.source.key.owner, OWNER);
        assert_eq!(
            plan.action,
            MergeAction::ConflictCopy {
                local: PlannedPage {
                    title: "Notes".into(),
                    content: parse_json(&ours).unwrap(),
                    categories: tags.to_vec(),
                    color: None,
                },
                reason: ConflictReason::Body(ConflictKind::OverlappingEdit),
            }
        );
        let mut without_mail = access(PageId::SharedCopy(ID));
        without_mail.protection = Protection::UnlockedFor(EDITOR);
        assert_eq!(
            plan_merge(TENANT, &without_mail, base, local, head),
            Ok(plan)
        );
    }

    #[test]
    fn delete_edit_and_competing_inserts_never_save_a_preview() {
        let old = doc(&["old"]);
        let edit = doc(&["edit"]);
        let empty = doc(&[]);
        for (base, local, head, kind) in [
            (&old, &empty, &edit, ConflictKind::DeleteVsModify),
            (&old, &edit, &empty, ConflictKind::DeleteVsModify),
            (&empty, &edit, &old, ConflictKind::ConcurrentInsert),
        ] {
            let MergeAction::ConflictCopy {
                local: copy,
                reason,
            } = action(base, local, head)
            else {
                panic!("expected a conflict copy");
            };
            assert_eq!(reason, ConflictReason::Body(kind));
            assert_eq!(copy.content, parse_json::<Value>(local).unwrap());
        }
    }

    #[test]
    fn conflicting_metadata_alone_requires_a_copy() {
        let live = access(PageId::PrivateOriginal(ID));
        let body = doc(&[]);
        let (base, mut local, mut head) = inputs(&live, &body, &body, &body);
        let ours = ["ours".into()];
        let theirs = ["theirs".into()];
        for reason in [
            ConflictReason::Color,
            ConflictReason::Categories,
            ConflictReason::Title,
        ] {
            match reason {
                ConflictReason::Color => {
                    local.fields.color = Some("pink");
                    head.fields.color = Some("green");
                }
                ConflictReason::Categories => {
                    local.fields.categories = &ours;
                    head.fields.categories = &theirs;
                }
                _ => {
                    local.fields.title = "Local";
                    head.fields.title = "Head";
                }
            }
            assert_eq!(
                plan_merge(TENANT, &live, base, local, head).unwrap().action,
                MergeAction::ConflictCopy {
                    local: local.fields.decode().unwrap(),
                    reason
                }
            );
        }
    }

    #[test]
    fn scope_denial_precedes_content_errors_on_every_branch() {
        let live = access(PageId::PrivateOriginal(ID));
        let (base, local, head) = inputs(&live, b"bad", b"bad", b"bad");
        let denied = Err(RecoveryError::Unavailable);
        for tenant in [0, TENANT + 1] {
            assert_eq!(plan_merge(tenant, &live, base, local, head), denied);
        }
        let key = live.key;
        for scope in [
            PageScope {
                tenant_id: TENANT + 1,
                key,
            },
            PageScope {
                key: PageKey {
                    owner: EDITOR,
                    ..key
                },
                ..base.scope
            },
            PageScope {
                key: PageKey {
                    section: [3; 16],
                    ..key
                },
                ..base.scope
            },
            PageScope {
                key: PageKey {
                    page: PageId::PrivateOriginal([4; 16]),
                    ..key
                },
                ..base.scope
            },
            PageScope {
                key: PageKey {
                    page: PageId::SharedCopy(ID),
                    ..key
                },
                ..base.scope
            },
        ] {
            assert_eq!(
                plan_merge(TENANT, &live, StoredPage { scope, ..base }, local, head),
                denied
            );
            assert_eq!(
                plan_merge(TENANT, &live, base, OfflineEdit { scope, ..local }, head),
                denied
            );
            assert_eq!(
                plan_merge(TENANT, &live, base, local, StoredPage { scope, ..head }),
                denied
            );
        }
        let foreign = OfflineEdit {
            actor: EDITOR,
            ..local
        };
        assert_eq!(plan_merge(TENANT, &live, base, foreign, head), denied);
    }

    #[test]
    fn locks_revocation_holds_and_new_recipients_block_replay() {
        let original = access(PageId::SharedCopy(ID));
        let old = doc(&["old"]);
        let edit = doc(&["edit"]);
        let (base, local, head) = inputs(&original, &old, &edit, &old);
        let mut live = access(PageId::SharedCopy(ID));
        let denied = Err(RecoveryError::Unavailable);
        for protection in [Protection::Locked, Protection::UnlockedFor(OWNER)] {
            live.protection = protection;
            assert_eq!(plan_merge(TENANT, &live, base, local, head), denied);
        }
        live.protection = Protection::Open;
        live.grants.insert(EDITOR, Role::Reader);
        assert_eq!(plan_merge(TENANT, &live, base, local, head), denied);
        let restricted = StoredPage {
            grants: &live.grants,
            ..base
        };
        assert_eq!(
            plan_merge(TENANT, &original, restricted, local, head),
            denied
        );
        live.grants.clear();
        assert_eq!(plan_merge(TENANT, &live, base, local, head), denied);
        live.grants.insert(EDITOR, Role::Editor);
        live.grants.insert(11, Role::Reader);
        assert_eq!(
            plan_merge(TENANT, &live, base, local, head),
            Err(RecoveryError::AccessExpansion)
        );
        let held = StoredPage {
            policy: Policy::LegalHold,
            ..head
        };
        assert_eq!(
            plan_merge(TENANT, &original, base, local, held),
            Err(RecoveryError::PolicyBlocked(Policy::LegalHold))
        );
        let deleted = StoredPage {
            deleted: true,
            ..head
        };
        assert_eq!(plan_merge(TENANT, &original, base, local, deleted), denied);
    }

    #[test]
    fn identical_revisions_must_have_identical_grants() {
        let live = access(PageId::SharedCopy(ID));
        let old = doc(&["old"]);
        let edit = doc(&["edit"]);
        let (mut base, local, mut head) = inputs(&live, &old, &edit, &old);
        let mut earlier = live.grants.clone();
        earlier.insert(11, Role::Reader);
        base.grants = &earlier;
        assert!(plan_merge(TENANT, &live, base, local, head).is_ok());
        head.revision = base.revision;
        assert_eq!(
            plan_merge(TENANT, &live, base, local, head),
            Err(RecoveryError::InvalidHistory)
        );
    }

    #[test]
    fn reject_missing_inconsistent_or_exhausted_revisions() {
        let live = access(PageId::PrivateOriginal(ID));
        let old = doc(&["old"]);
        let edit = doc(&["edit"]);
        let (base, local, mut head) = inputs(&live, &old, &edit, &edit);
        for base_revision in [0, 3, 5] {
            let stale = OfflineEdit {
                base_revision,
                ..local
            };
            assert_eq!(
                plan_merge(TENANT, &live, base, stale, head),
                Err(RecoveryError::StaleRevision)
            );
        }
        head.revision = 3;
        assert_eq!(
            plan_merge(TENANT, &live, base, local, head),
            Err(RecoveryError::StaleRevision)
        );
        head.revision = base.revision;
        assert_eq!(
            plan_merge(TENANT, &live, base, local, head),
            Err(RecoveryError::InvalidHistory)
        );
        head.fields = base.fields;
        head.revision = i64::MAX;
        assert_eq!(
            plan_merge(TENANT, &live, base, local, head),
            Err(RecoveryError::RevisionOverflow)
        );
    }

    #[test]
    fn private_fields_and_malformed_inputs_cannot_reach_a_copy() {
        let live = access(PageId::SharedCopy(ID));
        let old = doc(&["old"]);
        let head = doc(&["head"]);
        for bad in [
            br#"{"type":"doc","content":[],"personal_tags":["secret"]}"#.as_slice(),
            br#"{"type":"doc","content":[{"type":"paragraph","mail_ref":"secret"}]}"#,
            br#"{"type":"doc","content":[],"content":[]}"#,
        ] {
            for (base, local, head) in [
                inputs(&live, &old, bad, &head),
                inputs(&live, bad, &old, &head),
                inputs(&live, &old, &old, bad),
                inputs(&live, bad, bad, bad),
            ] {
                assert_eq!(
                    plan_merge(TENANT, &live, base, local, head),
                    Err(RecoveryError::InvalidContent(NotesError::InvalidDocument))
                );
            }
        }
        let too_big = vec![b' '; CONTENT_BYTES_MAX + 1];
        let (base, local, head) = inputs(&live, &old, &too_big, &head);
        assert_eq!(
            plan_merge(TENANT, &live, base, local, head),
            Err(RecoveryError::InvalidContent(NotesError::DocumentTooLarge))
        );
    }

    #[test]
    fn metadata_that_would_be_trimmed_or_deduplicated_is_rejected() {
        let live = access(PageId::PrivateOriginal(ID));
        let body = doc(&["draft"]);
        let (base, mut local, head) = inputs(&live, &body, &body, &body);
        local.fields.title = " draft ";
        assert_eq!(
            plan_merge(TENANT, &live, base, local, head),
            Err(RecoveryError::InvalidContent(NotesError::InvalidTitle))
        );
        local.fields.title = "Draft";
        let tags = ["Team".into(), "team".into()];
        local.fields.categories = &tags;
        assert_eq!(
            plan_merge(TENANT, &live, base, local, head),
            Err(RecoveryError::InvalidContent(NotesError::InvalidCategory))
        );
    }

    #[test]
    fn checklist_items_count_toward_the_inclusive_block_limit() {
        let item = json!({"type":"taskItem","content":[{"type":"paragraph"}]});
        let checklist = |count| {
            json!({
                "type": "doc",
                "content": [{"type": "taskList", "content": vec![item.clone(); count]}]
            })
        };
        assert_eq!(blocks(&checklist(MAX_BLOCKS - 1)), Some(MAX_BLOCKS));
        let beyond = checklist(MAX_BLOCKS).to_string();
        assert!(matches!(
            action(&doc(&["base"]), beyond.as_bytes(), &doc(&["server"])),
            MergeAction::ConflictCopy {
                reason: ConflictReason::DiffLimit,
                ..
            }
        ));
    }

    #[test]
    fn diff_caps_and_oversized_combination_preserve_the_whole_draft() {
        let old = doc(&["a", "b"]);
        let server = doc(&["a", "B"]);
        let large = doc(&vec!["x"; MAX_BLOCKS + 1]);
        let many = doc(&vec!["y"; MAX_BLOCKS]);
        let other = doc(&vec!["z"; MAX_DIFF_BLOCKS - MAX_BLOCKS]);
        let long = "x".repeat(18_000);
        let prefix = doc(&[&long, &long, "a", "b"]);
        let suffix = doc(&["a", "b", &long, &long]);
        for (local, head, expected) in [
            (&large, &server, ConflictReason::DiffLimit),
            (&many, &other, ConflictReason::DiffLimit),
            (
                &prefix,
                &suffix,
                ConflictReason::MergedDocumentRejected(NotesError::DocumentTooLarge),
            ),
        ] {
            let MergeAction::ConflictCopy {
                local: copy,
                reason,
            } = action(&old, local, head)
            else {
                panic!("expected a conflict copy");
            };
            assert_eq!(reason, expected);
            assert_eq!(copy.content, parse_json::<Value>(local).unwrap());
        }
    }
}
