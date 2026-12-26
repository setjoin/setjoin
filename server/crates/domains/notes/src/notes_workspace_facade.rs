//! In-memory Notes preparation and recovery for one page. Supply verified
//! destinations, trusted history and fresh access decisions on every operation.
//! Only canonical title and body cross the shared indexing boundary. Import
//! plans, captures with references and private ink stay with the owner.
//! No writes, receipt acknowledgements or cached access decisions.
#![forbid(unsafe_code)]

use crate::canonical::{
    self, NotesError, CONTENT_BYTES_MAX, CONTENT_DEPTH_MAX, FILES_MAX, TITLE_MAX,
};
use crate::ink_stroke_model::{CanonicalCanvas, InkCanvas, InkError};
use crate::onenote_import::{self, ImportLedger, ImportPlan, Notebook, Permissions, SourceContent};
use crate::outlook_import::{self, IMPORT_BODY_LIMIT};
use crate::page_merge::{merge_page, PageMerge};
use crate::quick_capture_parser::{
    normalize_quick_capture, NormalizedCapture, QuickCapture, Visibility,
};
use crate::recovery::{
    Grants, LiveAccess, PageHistory, PageId, PageKey, PageView, Policy, RecoveryError, Revision,
    Role,
};
use crate::search_tokenizer::{OwnerPrivateIndexDoc, SharedIndexDoc, MAX_INPUT_BYTES};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// A bounded working set, including revisions appended by restore. Reload a
/// smaller window from trusted storage when full. Never evict a restore source.
pub const MAX_REVISIONS: usize = 32;
pub const MAX_GRANTS: usize = 1024;
pub const MAX_MAIL_REFS: usize = 256;
pub const MAX_IMPORT_ITEMS: usize = 500;
/// The planner includes the notebook ID in every target and parent digest.
pub const MAX_SOURCE_ID_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkspaceError {
    Notes(NotesError),
    Recovery(RecoveryError),
    Ink(InkError),
    HistoryFull,
}

impl From<RecoveryError> for WorkspaceError {
    fn from(error: RecoveryError) -> Self {
        Self::Recovery(error)
    }
}

/// A draft for the existing write boundary. Resolve a private message under
/// live mail access there. Its message ID is never a note-side reference ID.
pub struct CaptureDraft {
    pub capture: NormalizedCapture,
    pub content: Value,
}

/// A page-scoped revision marker, never proof of access. Excludes grants,
/// resolved metadata and search tokens so grant changes cannot rewrite it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryCheckpoint {
    pub key: PageKey,
    pub revision: i64,
    pub restored_from: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutlookBatch {
    pub items: usize,
    pub package_sha256: [u8; 32],
}

pub struct NotesWorkspace {
    history: PageHistory,
    restore_checks: BTreeMap<i64, RestoreChecks>,
}

// PageView hides historical grants, policy and unreadable mail references.
// Keep only the metadata needed to check a restore without appending it.
struct RestoreChecks {
    grants: Grants,
    policy: Policy,
    mail_ref_count: usize,
}

impl NotesWorkspace {
    /// Normalize the draft before constructing any canonical text nodes.
    pub fn capture(
        owner: i64,
        destination: Visibility,
        input: QuickCapture<'_>,
    ) -> Result<CaptureDraft, NotesError> {
        let capture = normalize_quick_capture(owner, destination, input)?;
        let content = if capture.body.is_empty() {
            canonical::empty_document()
        } else {
            json!({"type": "doc", "content": [{
                "type": "paragraph", "content": [{"type": "text", "text": capture.body}]
            }]})
        };
        canonical::validate_content(&content)?;
        canonical::search_text(&content)?;
        Ok(CaptureDraft { capture, content })
    }

    /// Bound decoded trees before cloning them for the recovery codec.
    pub fn load(key: PageKey, revisions: &[Revision]) -> Result<Self, WorkspaceError> {
        if revisions.len() > MAX_REVISIONS {
            return Err(WorkspaceError::HistoryFull);
        }
        for revision in revisions {
            if revision.title.len() > TITLE_MAX * 4
                || revision.attachments.len() > FILES_MAX
                || revision.mail_refs.len() > MAX_MAIL_REFS
                || revision.grants.len() > MAX_GRANTS
            {
                return Err(WorkspaceError::Notes(NotesError::DocumentTooLarge));
            }
            if (matches!(key.page, PageId::SharedCopy(_)) && !revision.mail_refs.is_empty())
                || revision.mail_refs.contains(&[0; 16])
            {
                return Err(RecoveryError::InvalidHistory.into());
            }
            let mut budget = CONTENT_BYTES_MAX;
            bound_tree(&revision.body, 0, &mut budget).map_err(WorkspaceError::Notes)?;
            // Reject malformed, allocation-heavy trees before cloning the window.
            canonical::validate_content(&revision.body).map_err(WorkspaceError::Notes)?;
        }
        Ok(Self {
            history: PageHistory::load(key, revisions.to_vec())?,
            restore_checks: revisions
                .iter()
                .map(|r| {
                    let checks = RestoreChecks {
                        grants: r.grants.clone(),
                        policy: r.policy,
                        mail_ref_count: r.mail_refs.len(),
                    };
                    (r.number, checks)
                })
                .collect(),
        })
    }

    fn current<'a>(&'a self, access: &'a LiveAccess) -> Result<PageView<'a>, RecoveryError> {
        check_access_size(access)?;
        self.history.current(access)
    }

    fn private_page<'a>(&'a self, access: &'a LiveAccess) -> Result<PageView<'a>, RecoveryError> {
        if access.actor != access.key.owner
            || !matches!(access.key.page, PageId::PrivateOriginal(_))
        {
            return Err(RecoveryError::Unavailable);
        }
        self.current(access)
    }

    /// The only input to shared search is the authorized canonical projection.
    pub fn shared_index(&self, access: &LiveAccess) -> Result<SharedIndexDoc, RecoveryError> {
        let page = self.current(access)?;
        Ok(SharedIndexDoc::from_page(page.title, page.search_text))
    }

    /// Resolve just one attached, independently readable reference at a time.
    /// A stale grant, detached reference or failed live lookup yields no index.
    pub fn owner_mail_index<'a>(
        &self,
        access: &LiveAccess,
        reference: [u8; 16],
        resolve: impl FnOnce([u8; 16]) -> Option<&'a str>,
    ) -> Result<OwnerPrivateIndexDoc, RecoveryError> {
        let page = self.private_page(access)?;
        if !page.mail_refs.contains(&reference) {
            return Err(RecoveryError::Unavailable);
        }
        let text = resolve(reference)
            .filter(|text| text.len() <= MAX_INPUT_BYTES)
            .ok_or(RecoveryError::Unavailable)?;
        Ok(OwnerPrivateIndexDoc::from_metadata(Some(text), None))
    }

    /// The caller verifies consent before constructing the owner-only canvas.
    /// The stroke model enforces per-stroke and aggregate point limits.
    pub fn ink(
        &self,
        access: &LiveAccess,
        canvas: &InkCanvas<'_>,
    ) -> Result<CanonicalCanvas, WorkspaceError> {
        self.private_page(access)?;
        canvas.canonicalize().map_err(WorkspaceError::Ink)
    }

    /// Preview only. Both stored versions must be readable. The merge codec
    /// preflights all three trees and validates the resulting document.
    pub fn merge(
        &self,
        access: &LiveAccess,
        base_revision: i64,
        local: &Value,
    ) -> Result<PageMerge, WorkspaceError> {
        let head = self.current(access)?;
        let versions = self.history.compare(access, base_revision, head.number)?;
        if versions.before.deleted {
            return Err(RecoveryError::Unavailable.into());
        }
        merge_page(versions.before.body, local, versions.after.body).map_err(WorkspaceError::Notes)
    }

    pub fn checkpoint(&self, access: &LiveAccess) -> Result<RecoveryCheckpoint, RecoveryError> {
        let page = self.current(access)?;
        Ok(RecoveryCheckpoint {
            key: access.key,
            revision: page.number,
            restored_from: page.restored_from,
        })
    }

    /// A deleted head can still be restored by its trusted revision number.
    pub fn restore(
        &mut self,
        access: &LiveAccess,
        expected_head: i64,
        source: i64,
    ) -> Result<RecoveryCheckpoint, WorkspaceError> {
        check_access_size(access)?;
        let original = self
            .restore_checks
            .get(&source)
            .ok_or(RecoveryError::Unavailable)?;
        if self.restore_checks.len() >= MAX_REVISIONS {
            // Match PageHistory::restore before disclosing capacity. Compare
            // against the actual head, including when it has been deleted.
            let (&number, head) = self
                .restore_checks
                .last_key_value()
                .ok_or(RecoveryError::Unavailable)?;
            let versions = self.history.compare(access, number, source)?;
            if expected_head != number {
                return Err(RecoveryError::StaleRevision.into());
            }
            if source == number && !versions.before.deleted {
                return Err(RecoveryError::AlreadyCurrent.into());
            }
            for grants in [&access.grants, &head.grants, &original.grants] {
                if access.actor != access.key.owner
                    && grants.get(&access.actor) != Some(&Role::Editor)
                {
                    return Err(RecoveryError::Forbidden.into());
                }
            }
            for policy in [access.policy, head.policy, original.policy] {
                if policy != Policy::Clear {
                    return Err(RecoveryError::PolicyBlocked(policy).into());
                }
            }
            for (id, role) in &access.grants {
                if head.grants.get(id) < Some(role) || original.grants.get(id) < Some(role) {
                    return Err(RecoveryError::AccessExpansion.into());
                }
            }
            if versions.after.mail_refs.len() != original.mail_ref_count {
                return Err(RecoveryError::Forbidden.into());
            }
            number
                .checked_add(1)
                .ok_or(RecoveryError::RevisionOverflow)?;
            return Err(WorkspaceError::HistoryFull);
        }
        let revision = self.history.restore(access, expected_head, source)?;
        let checks = RestoreChecks {
            grants: access.grants.clone(),
            policy: access.policy,
            mail_ref_count: original.mail_ref_count,
        };
        self.restore_checks.insert(revision, checks);
        Ok(RecoveryCheckpoint {
            key: access.key,
            revision,
            restored_from: Some(source),
        })
    }

    /// Use one ledger per destination account and grants for this inventory.
    /// Apply the Outlook batch size and count ceilings to decoded OneNote
    /// payloads too, including attachments and text that will be discarded.
    /// Shared destinations cannot stage even independently readable mail.
    pub fn preflight_onenote<'a>(
        destination: Visibility,
        book: &'a Notebook,
        mut permissions: Permissions,
        ledger: &ImportLedger,
    ) -> Result<ImportPlan<'a>, NotesError> {
        if book.items.len() > MAX_IMPORT_ITEMS
            || permissions.private_originals.len() > MAX_GRANTS
            || permissions.shared_copies.len() > MAX_GRANTS
            || permissions.email_references.len() > MAX_GRANTS
        {
            return Err(NotesError::DocumentTooLarge);
        }
        let mut budget = IMPORT_BODY_LIMIT;
        charge_id(&mut budget, &book.id)?;
        charge(&mut budget, book.title.len())?;
        for item in &book.items {
            charge_id(&mut budget, &item.id)?;
            charge_id(&mut budget, &item.parent_id)?;
            match &item.content {
                SourceContent::SectionGroup { title } | SourceContent::Section { title } => {
                    charge(&mut budget, title.len())?;
                }
                SourceContent::Page { title, text } => {
                    charge(&mut budget, title.len())?;
                    charge(&mut budget, text.len())?;
                }
                SourceContent::Attachment { name, bytes } => {
                    charge(&mut budget, name.len())?;
                    charge(&mut budget, bytes.len())?;
                }
                SourceContent::RevisionHistory => {}
                SourceContent::InternalLink { target_page_id } => {
                    charge_id(&mut budget, target_page_id)?;
                }
                SourceContent::Quote {
                    source_id, text, ..
                } => {
                    charge_id(&mut budget, source_id)?;
                    charge(&mut budget, text.len())?;
                }
                SourceContent::EmailReference {
                    message_id,
                    quoted_text,
                } => {
                    charge_id(&mut budget, message_id)?;
                    charge(&mut budget, quoted_text.len())?;
                }
            }
        }
        if destination == Visibility::Shared {
            permissions.email_references.clear();
        }
        Ok(onenote_import::preflight(book, &permissions, ledger))
    }

    /// Check the E02 staging envelope only. The existing Outlook write path
    /// validates again and SQL classifies or quarantines individual records.
    /// No raw record or source metadata is returned for indexing.
    pub fn preflight_outlook(raw: &[u8]) -> Result<OutlookBatch, NotesError> {
        if raw.len() > IMPORT_BODY_LIMIT {
            return Err(NotesError::DocumentTooLarge);
        }
        let body: Value =
            setjoin_contracts::json::parse_json(raw).map_err(|_| NotesError::InvalidRequest)?;
        outlook_import::check_json(&body, 1)?;
        let fields = body.as_object().ok_or(NotesError::InvalidRequest)?;
        if fields.keys().any(|key| {
            !matches!(
                key.as_str(),
                "targetMode" | "items" | "targetNotebookId" | "targetSectionId"
            )
        }) {
            return Err(NotesError::InvalidRequest);
        }
        match body.get("targetMode").and_then(Value::as_str) {
            Some("quick_notes") if fields.len() == 2 => {}
            Some("section") => {
                for key in ["targetNotebookId", "targetSectionId"] {
                    crate::parse_uuid(
                        fields
                            .get(key)
                            .and_then(Value::as_str)
                            .ok_or(NotesError::InvalidRequest)?,
                    )?;
                }
            }
            _ => return Err(NotesError::InvalidRequest),
        }
        let items = fields
            .get("items")
            .and_then(Value::as_array)
            .filter(|items| (1..=MAX_IMPORT_ITEMS).contains(&items.len()))
            .ok_or(NotesError::InvalidRequest)?;
        let mut budget = IMPORT_BODY_LIMIT;
        for item in items {
            let bytes = serde_json::to_vec(item).map_err(|_| NotesError::InvalidDocument)?;
            if bytes.len() > CONTENT_BYTES_MAX {
                return Err(NotesError::DocumentTooLarge);
            }
            charge(&mut budget, bytes.len())?;
        }
        Ok(OutlookBatch {
            items: items.len(),
            package_sha256: Sha256::digest(raw).into(),
        })
    }
}

fn check_access_size(access: &LiveAccess) -> Result<(), RecoveryError> {
    if access.grants.len() > MAX_GRANTS || access.readable_mail.len() > MAX_MAIL_REFS {
        return Err(RecoveryError::Unavailable);
    }
    Ok(())
}

fn charge_id(remaining: &mut usize, id: &str) -> Result<(), NotesError> {
    if id.len() > MAX_SOURCE_ID_BYTES {
        return Err(NotesError::DocumentTooLarge);
    }
    charge(remaining, id.len())
}

fn charge(remaining: &mut usize, bytes: usize) -> Result<(), NotesError> {
    *remaining = remaining
        .checked_sub(bytes)
        .ok_or(NotesError::DocumentTooLarge)?;
    Ok(())
}

// Like page_merge's preflight, charge a lower bound before the canonical
// codec serializes. Each node can add a content array and leaf mark objects.
fn bound_tree(value: &Value, depth: usize, budget: &mut usize) -> Result<(), NotesError> {
    if depth > 2 * CONTENT_DEPTH_MAX + 4 {
        return Err(NotesError::InvalidDocument);
    }
    charge(budget, 1)?;
    let next = depth.checked_add(1).ok_or(NotesError::InvalidDocument)?;
    match value {
        Value::Object(fields) => {
            for (key, child) in fields {
                charge(budget, key.len())?;
                bound_tree(child, next, budget)?;
            }
        }
        Value::Array(children) => {
            for child in children {
                bound_tree(child, next, budget)?;
            }
        }
        Value::String(text) => charge(budget, text.len())?,
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ink_stroke_model::{
        InkColor, InkStroke, OwnerOnly, Point, Tool, MAX_POINTS_PER_STROKE, MAX_STROKES,
    };
    use crate::onenote_import::{Origin, Outcome, PlannedContent, SourceItem, SourceState};
    use crate::quick_capture_parser::MailRef;
    use crate::recovery::Protection;

    const REFERENCE: [u8; 16] = [3; 16];
    const LINK: MailRef = MailRef {
        owner_user_id: 7,
        message_id: 98765,
    };

    fn access(page: PageId) -> LiveAccess {
        LiveAccess {
            key: PageKey {
                owner: 7,
                section: [2; 16],
                page,
            },
            actor: 7,
            protection: Protection::Open,
            grants: Grants::new(),
            policy: Policy::Clear,
            readable_mail: [REFERENCE].into(),
        }
    }

    fn draft(destination: Visibility, body: &str) -> CaptureDraft {
        NotesWorkspace::capture(
            7,
            destination,
            QuickCapture {
                title: "<b>Plan</b>",
                body,
                tags: &[],
                mail_ref: Some(LINK),
            },
        )
        .expect("valid capture")
    }

    fn revision(number: i64, draft: CaptureDraft) -> Revision {
        // Simulate a trusted store binding the message to a note-side ID.
        let mail_refs = draft
            .capture
            .mail_ref()
            .map(|_| REFERENCE)
            .into_iter()
            .collect();
        Revision {
            number,
            deleted: false,
            grants: Grants::new(),
            policy: Policy::Clear,
            title: draft.capture.title,
            body: draft.content,
            attachments: vec![],
            mail_refs,
        }
    }

    #[test]
    fn capture_search_and_revocation_keep_mail_out_of_page_text() {
        let mut live = access(PageId::PrivateOriginal([1; 16]));
        let page = revision(
            1,
            draft(Visibility::Private, "Public <script>hidden</script>body"),
        );
        let workspace = NotesWorkspace::load(live.key, &[page]).unwrap();
        let before = workspace.checkpoint(&live).unwrap();
        let private = workspace
            .owner_mail_index(&live, REFERENCE, |_| Some("MailOnly 98765"))
            .unwrap();
        assert_eq!(private.owner_tokens(), ["mailonly", "98765"]);
        assert_eq!(
            workspace.shared_index(&live).unwrap().tokens(),
            ["plan", "public", "body"]
        );
        assert!(workspace
            .owner_mail_index(&live, REFERENCE, |_| None)
            .is_err());
        let over_limit = "x".repeat(MAX_INPUT_BYTES + 1);
        assert!(workspace
            .owner_mail_index(&live, REFERENCE, |_| Some(&over_limit))
            .is_err());
        live.actor = 9;
        assert!(workspace
            .owner_mail_index(&live, REFERENCE, |_| panic!("foreign actor"))
            .is_err());
        live.actor = 7;
        live.readable_mail.insert([9; 16]);
        assert!(workspace
            .owner_mail_index(&live, [9; 16], |_| panic!("detached"))
            .is_err());
        live.readable_mail.clear();
        assert!(workspace
            .owner_mail_index(&live, REFERENCE, |_| panic!("revoked"))
            .is_err());
        assert_eq!(workspace.checkpoint(&live), Ok(before));
        live.protection = Protection::Locked;
        assert!(workspace.shared_index(&live).is_err());
        assert_eq!(workspace.checkpoint(&live), Err(RecoveryError::Unavailable));
    }

    #[test]
    fn shared_page_cannot_resolve_or_inherit_a_private_reference() {
        let mut live = access(PageId::SharedCopy([1; 16]));
        let linked = revision(1, draft(Visibility::Private, "Visible"));
        assert!(matches!(
            NotesWorkspace::load(live.key, &[linked]),
            Err(WorkspaceError::Recovery(RecoveryError::InvalidHistory))
        ));
        let mut page = revision(1, draft(Visibility::Shared, "Visible"));
        assert!(page.mail_refs.is_empty());
        page.grants.insert(9, Role::Reader);
        live.grants.clone_from(&page.grants);
        let workspace = NotesWorkspace::load(live.key, &[page]).unwrap();
        for actor in [7, 9] {
            live.actor = actor;
            assert_eq!(
                workspace.shared_index(&live).unwrap().tokens(),
                ["plan", "visible"]
            );
            assert!(workspace
                .owner_mail_index(&live, REFERENCE, |_| panic!("shared"))
                .is_err());
        }
        live.grants.clear();
        assert!(workspace.shared_index(&live).is_err());
    }

    #[test]
    fn merge_preview_and_failed_restores_do_not_advance_checkpoints() {
        let mut live = access(PageId::PrivateOriginal([1; 16]));
        let pages = [
            revision(2, draft(Visibility::Private, "Original")),
            revision(7, draft(Visibility::Private, "Remote")),
        ];
        let mut workspace = NotesWorkspace::load(live.key, &pages).unwrap();
        let before = workspace.checkpoint(&live).unwrap();
        let local = draft(Visibility::Private, "Local").content;
        let preview = workspace.merge(&live, 2, &local).unwrap();
        assert_eq!(preview.conflicts.len(), 1);
        assert_eq!(preview.content, pages[0].body);
        let malformed = json!({"type":"doc","content":[],"mail_ref":"secret"});
        assert_eq!(
            workspace.merge(&live, 2, &malformed),
            Err(WorkspaceError::Notes(NotesError::InvalidDocument))
        );
        let oversized = Value::String("x".repeat(CONTENT_BYTES_MAX));
        assert_eq!(
            workspace.merge(&live, 2, &oversized),
            Err(WorkspaceError::Notes(NotesError::DocumentTooLarge))
        );
        live.readable_mail.clear();
        assert_eq!(
            workspace.restore(&live, 7, 2),
            Err(RecoveryError::Forbidden.into())
        );
        live.readable_mail.insert(REFERENCE);
        assert_eq!(
            workspace.restore(&live, 6, 2),
            Err(RecoveryError::StaleRevision.into())
        );
        assert_eq!(workspace.checkpoint(&live), Ok(before));
        let restored = workspace.restore(&live, 7, 2).unwrap();
        assert_eq!(restored.revision, 8);
        assert_eq!(restored.restored_from, Some(2));
        assert_eq!(workspace.checkpoint(&live), Ok(restored));
        assert_eq!(
            workspace.shared_index(&live).unwrap().tokens(),
            ["plan", "original"]
        );
        let mut replay = NotesWorkspace::load(live.key, &pages).unwrap();
        assert_eq!(replay.restore(&live, 7, 2), Ok(restored));
    }

    #[test]
    fn full_window_requires_a_current_editable_unrestricted_restore() {
        let mut live = access(PageId::SharedCopy([1; 16]));
        live.actor = 9;
        live.grants.insert(9, Role::Editor);
        let head = i64::try_from(MAX_REVISIONS).unwrap();
        let mut pages: Vec<_> = (1..=head)
            .map(|number| {
                let mut page = revision(number, draft(Visibility::Shared, "Retained"));
                page.grants.clone_from(&live.grants);
                page
            })
            .collect();
        pages[1].grants.insert(9, Role::Reader);
        pages[2].policy = Policy::Retention;
        let mut workspace = NotesWorkspace::load(live.key, &pages).unwrap();
        let before = workspace.checkpoint(&live).unwrap();
        live.grants.insert(9, Role::Reader);
        assert_eq!(
            workspace.restore(&live, head, 1),
            Err(RecoveryError::Forbidden.into())
        );
        live.grants.insert(9, Role::Editor);
        assert_eq!(
            workspace.restore(&live, head, 2),
            Err(RecoveryError::Forbidden.into())
        );
        assert_eq!(
            workspace.restore(&live, 1, 1),
            Err(RecoveryError::StaleRevision.into())
        );
        assert_eq!(
            workspace.restore(&live, head, 3),
            Err(RecoveryError::PolicyBlocked(Policy::Retention).into())
        );
        live.policy = Policy::LegalHold;
        assert_eq!(
            workspace.restore(&live, head, 1),
            Err(RecoveryError::PolicyBlocked(Policy::LegalHold).into())
        );
        live.policy = Policy::Clear;
        assert_eq!(
            workspace.restore(&live, head, 1),
            Err(WorkspaceError::HistoryFull)
        );
        assert_eq!(workspace.checkpoint(&live), Ok(before));
    }

    #[test]
    fn recovery_window_never_evicts_or_advances_on_failure() {
        let mut live = access(PageId::PrivateOriginal([1; 16]));
        let mut page = revision(1, draft(Visibility::Private, "Retained"));
        page.deleted = true;
        let mut workspace = NotesWorkspace::load(live.key, &[page.clone()]).unwrap();
        assert!(workspace.shared_index(&live).is_err());
        assert_eq!(workspace.restore(&live, 1, 1).unwrap().revision, 2);
        for head in 2..i64::try_from(MAX_REVISIONS).unwrap() {
            workspace.restore(&live, head, 1).unwrap();
        }
        let before = workspace.checkpoint(&live).unwrap();
        assert_eq!(
            workspace.restore(&live, before.revision, 1),
            Err(WorkspaceError::HistoryFull)
        );
        assert_eq!(workspace.checkpoint(&live), Ok(before));
        live.readable_mail.clear();
        assert_eq!(
            workspace.restore(&live, before.revision, 2),
            Err(RecoveryError::Forbidden.into())
        );
        live.protection = Protection::Locked;
        assert_eq!(
            workspace.restore(&live, before.revision, 1),
            Err(RecoveryError::Unavailable.into())
        );
        page.body = Value::String("x".repeat(CONTENT_BYTES_MAX));
        assert!(matches!(
            NotesWorkspace::load(live.key, std::slice::from_ref(&page)),
            Err(WorkspaceError::Notes(NotesError::DocumentTooLarge))
        ));
        page.body = (0..80).fold(Value::Null, |inner, _| Value::Array(vec![inner]));
        assert!(matches!(
            NotesWorkspace::load(live.key, &[page]),
            Err(WorkspaceError::Notes(NotesError::InvalidDocument))
        ));
    }

    #[test]
    fn ink_limits_and_consent_scope_are_independent_of_recovery() {
        let live = access(PageId::PrivateOriginal([1; 16]));
        let page = revision(1, draft(Visibility::Private, "Ink"));
        let workspace = NotesWorkspace::load(live.key, &[page]).unwrap();
        let before = workspace.checkpoint(&live).unwrap();
        let point = Point {
            x: 1.0,
            y: 1.0,
            pressure: 0.5,
        };
        let stroke = InkStroke {
            tool: Tool::Pen,
            color: InkColor::Blue,
            width: 1.0,
            points: &[point],
        };
        let canvas = InkCanvas {
            scope: OwnerOnly,
            width: 8.0,
            height: 8.0,
            strokes: &[stroke],
        };
        let ink = workspace.ink(&live, &canvas).unwrap();
        assert_eq!(
            ink.sha256(),
            workspace.ink(&live, &canvas).unwrap().sha256()
        );
        let too_many = vec![stroke; MAX_STROKES + 1];
        assert!(matches!(
            workspace.ink(
                &live,
                &InkCanvas {
                    strokes: &too_many,
                    ..canvas
                }
            ),
            Err(WorkspaceError::Ink(InkError::StrokeLimit))
        ));
        let points = vec![point; MAX_POINTS_PER_STROKE + 1];
        let long = InkStroke {
            points: &points,
            ..stroke
        };
        assert!(matches!(
            workspace.ink(
                &live,
                &InkCanvas {
                    strokes: &[long],
                    ..canvas
                }
            ),
            Err(WorkspaceError::Ink(InkError::PointLimit))
        ));
        assert_eq!(workspace.checkpoint(&live), Ok(before));
        let shared = access(PageId::SharedCopy([1; 16]));
        let page = revision(1, draft(Visibility::Shared, "Ink"));
        let workspace = NotesWorkspace::load(shared.key, &[page]).unwrap();
        assert!(matches!(
            workspace.ink(&shared, &canvas),
            Err(WorkspaceError::Recovery(RecoveryError::Unavailable))
        ));
    }

    #[test]
    fn onenote_retry_rechecks_mail_and_charges_even_discarded_quotes() {
        let item = |id: &str, parent: &str, content| SourceItem {
            id: id.into(),
            parent_id: parent.into(),
            state: SourceState::Readable,
            content,
        };
        let mail = |text| {
            item(
                "mail",
                "page",
                SourceContent::EmailReference {
                    message_id: "98765".into(),
                    quoted_text: text,
                },
            )
        };
        let mut book = Notebook {
            id: "book".into(),
            origin: Origin::PrivateOriginal,
            title: "Notes".into(),
            state: SourceState::Readable,
            items: vec![
                item(
                    "section",
                    "book",
                    SourceContent::Section {
                        title: "Work".into(),
                    },
                ),
                item(
                    "page",
                    "section",
                    SourceContent::Page {
                        title: "Plan".into(),
                        text: "Body".into(),
                    },
                ),
                mail("MailOnly".into()),
            ],
        };
        let grants = || Permissions {
            private_originals: ["book".into()].into(),
            email_references: ["98765".into()].into(),
            ..Permissions::default()
        };
        let mut ledger = ImportLedger::default();
        let shared =
            NotesWorkspace::preflight_onenote(Visibility::Shared, &book, grants(), &ledger)
                .unwrap();
        assert_eq!(shared.outcome, Outcome::Partial);
        assert!(!shared
            .pending
            .iter()
            .any(|item| matches!(item.content, PlannedContent::EmailReference { .. })));
        let text = shared
            .pending
            .iter()
            .find_map(|item| match item.content {
                PlannedContent::Page { text, .. } => Some(text),
                _ => None,
            })
            .unwrap();
        let live = access(PageId::SharedCopy([1; 16]));
        let page = revision(1, draft(Visibility::Shared, text));
        let workspace = NotesWorkspace::load(live.key, &[page]).unwrap();
        assert_eq!(
            workspace.shared_index(&live).unwrap().tokens(),
            ["plan", "body"]
        );
        let local = draft(Visibility::Shared, "Updated").content;
        let preview = workspace.merge(&live, 1, &local).unwrap();
        assert!(preview.conflicts.is_empty());
        assert_eq!(preview.content, local);
        assert_eq!(
            workspace.shared_index(&live).unwrap().tokens(),
            ["plan", "body"]
        );
        let plan = NotesWorkspace::preflight_onenote(Visibility::Private, &book, grants(), &ledger)
            .unwrap();
        assert_eq!(plan.outcome, Outcome::Complete);
        assert!(plan.pending.iter().any(|item| matches!(
            item.content,
            PlannedContent::EmailReference {
                message_id: "98765"
            }
        )));
        for step in &plan.pending {
            ledger.record_committed(step);
        }
        let retry =
            NotesWorkspace::preflight_onenote(Visibility::Private, &book, grants(), &ledger)
                .unwrap();
        assert!(retry.pending.is_empty());
        let mut denied = grants();
        denied.email_references.clear();
        let revoked =
            NotesWorkspace::preflight_onenote(Visibility::Private, &book, denied, &ledger).unwrap();
        assert_eq!(revoked.outcome, Outcome::Partial);
        book.items.push(mail("x".repeat(IMPORT_BODY_LIMIT)));
        assert_eq!(
            NotesWorkspace::preflight_onenote(Visibility::Shared, &book, grants(), &ledger),
            Err(NotesError::DocumentTooLarge)
        );
        book.items.clear();
        book.id = "x".repeat(MAX_SOURCE_ID_BYTES + 1);
        assert_eq!(
            NotesWorkspace::preflight_onenote(Visibility::Private, &book, grants(), &ledger),
            Err(NotesError::DocumentTooLarge)
        );
    }

    #[test]
    fn onenote_bounds_item_count_and_combined_attachment_bytes_before_planning() {
        let mut book = Notebook {
            id: "book".into(),
            origin: Origin::PrivateOriginal,
            title: "Notes".into(),
            state: SourceState::Readable,
            items: (0..=MAX_IMPORT_ITEMS)
                .map(|n| SourceItem {
                    id: n.to_string(),
                    parent_id: "book".into(),
                    state: SourceState::Missing,
                    content: SourceContent::RevisionHistory,
                })
                .collect(),
        };
        let check = |book: &Notebook| {
            NotesWorkspace::preflight_onenote(
                Visibility::Private,
                book,
                Permissions::default(),
                &ImportLedger::default(),
            )
            .map(|plan| plan.outcome)
        };
        assert_eq!(check(&book), Err(NotesError::DocumentTooLarge));
        book.items.truncate(2);
        for item in &mut book.items {
            item.content = SourceContent::Attachment {
                name: "file".into(),
                bytes: vec![0; IMPORT_BODY_LIMIT / 2],
            };
        }
        assert_eq!(check(&book), Err(NotesError::DocumentTooLarge));
    }

    #[test]
    fn outlook_staging_is_bounded_and_hashes_the_original_bytes() {
        let raw = br#"{"targetMode":"quick_notes","items":[{"mailRefs":["private"]}]}"#;
        let batch = NotesWorkspace::preflight_outlook(raw).unwrap();
        assert_eq!(batch.items, 1);
        assert_eq!(batch.package_sha256, <[u8; 32]>::from(Sha256::digest(raw)));
        for invalid in [
            r#"{"targetMode":"section","items":[{}]}"#,
            r#"{"targetMode":"quick_notes","items":[],"items":[{}]}"#,
            r#"{"targetMode":"quick_notes","items":[{"id":"\u0000"}]}"#,
            r#"{"targetMode":"quick_notes","items":[]}"#,
        ] {
            assert!(NotesWorkspace::preflight_outlook(invalid.as_bytes()).is_err());
        }
        let many =
            json!({"targetMode":"quick_notes","items":vec![json!({}); MAX_IMPORT_ITEMS + 1]});
        assert_eq!(
            NotesWorkspace::preflight_outlook(many.to_string().as_bytes()),
            Err(NotesError::InvalidRequest)
        );
        let nested = (0..16).fold(Value::Null, |inner, _| Value::Array(vec![inner]));
        let deep = json!({"targetMode":"quick_notes", "items":[nested]});
        assert_eq!(
            NotesWorkspace::preflight_outlook(deep.to_string().as_bytes()),
            Err(NotesError::InvalidDocument)
        );
        let large = json!({"targetMode":"quick_notes","items":["x".repeat(CONTENT_BYTES_MAX)]});
        assert_eq!(
            NotesWorkspace::preflight_outlook(large.to_string().as_bytes()),
            Err(NotesError::DocumentTooLarge)
        );
        assert_eq!(
            NotesWorkspace::preflight_outlook(&vec![0; IMPORT_BODY_LIMIT + 1]),
            Err(NotesError::DocumentTooLarge)
        );
    }
}
