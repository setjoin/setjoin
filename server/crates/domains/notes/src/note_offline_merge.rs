//! E06 Stage A. One in-memory queue per client and authenticated session.
//! Supply complete, canonical page-save fields and a trusted head. This layer
//! preserves the encoded document verbatim and never merges divergent bodies.
//! Only a reducer can commit a save or assign a sibling page ID. Keep durable
//! drafts until that commit is confirmed and recheck access and head there.
#![forbid(unsafe_code)]

use crate::canonical::NotesError;
use crate::conflict_merge_plan::{OfflineEdit, PageFields, PageScope, Provenance};
use crate::recovery::{PageId, PageKey};
use std::collections::BTreeMap;

/// Refuse more work at capacity. No eviction or coalescing of unsaved drafts.
pub const MAX_PENDING: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Session {
    pub tenant_id: i64,
    pub user_id: i64,
    pub epoch: u64,
}

/// Fresh host decision for this attempt, independent of the queued edit.
/// Use the current verified session epoch. Deny if the session was revoked,
/// the page was deleted, or any entitlement, editor, lock or policy check fails.
pub struct ReconnectAccess {
    pub session: Session,
    pub page: PageKey,
    pub can_edit: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueueError {
    ScopeMismatch,
    StaleSession,
    PermissionDenied,
    InvalidRevision,
    RevisionOverflow,
    NonMonotonicSequence,
    OutOfOrder,
    NotPending,
    DraftTooLarge,
    InvalidColor,
    InvalidDraft,
    QueueFull,
}

/// Only the page-save fields travel with the draft. Mail references,
/// attachments, grants and private annotations remain at their sources.
#[derive(Eq, PartialEq)]
pub struct PageDraft {
    pub title: String,
    pub content_json: Vec<u8>,
    pub categories: Vec<String>,
    pub color: Option<String>,
}

impl PageDraft {
    /// Bound the owned copy without normalizing or re-encoding any field.
    pub fn from_fields(fields: PageFields<'_>) -> Result<Self, QueueError> {
        let page = fields.decode().map_err(|error| match error {
            NotesError::DocumentTooLarge => QueueError::DraftTooLarge,
            NotesError::InvalidColor => QueueError::InvalidColor,
            _ => QueueError::InvalidDraft,
        })?;
        Ok(Self {
            title: page.title,
            content_json: fields.content_json.to_vec(),
            categories: page.categories,
            color: page.color,
        })
    }
}

pub struct PageHead {
    pub scope: PageScope,
    pub revision: i64,
    pub fields: PageDraft,
}

struct Pending {
    page: PageKey,
    base_revision: i64,
    fields: PageDraft,
}

pub enum MergeAction {
    /// The local snapshot is now the head. Retain the previous revision for history.
    FastForward { revision: i64, previous: PageDraft },
    /// Create a sibling in the source scope. The original head is unchanged.
    ConflictCopy { local: PageDraft },
}

#[must_use = "retain the previous revision or the complete conflict copy"]
pub struct MergeOutcome {
    pub client_seq: u64,
    pub provenance: Provenance,
    pub action: MergeAction,
}

pub struct OfflineQueue {
    session: Session,
    last_seq: u64,
    pending: BTreeMap<u64, Pending>,
}

impl OfflineQueue {
    pub fn new(session: Session) -> Result<Self, QueueError> {
        if session.tenant_id <= 0 || session.user_id <= 0 {
            return Err(QueueError::ScopeMismatch);
        }
        if session.epoch == 0 {
            return Err(QueueError::StaleSession);
        }
        Ok(Self {
            session,
            last_seq: 0,
            pending: BTreeMap::new(),
        })
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Sequence numbers are positive and strictly increasing across pages,
    /// even after a drain. Gaps are allowed. Use the observed server revision,
    /// never a speculative revision inferred from an earlier pending edit.
    pub fn enqueue(&mut self, client_seq: u64, edit: OfflineEdit<'_>) -> Result<(), QueueError> {
        let page = edit.scope.key;
        let valid_page = match page.page {
            PageId::PrivateOriginal(id) => id != [0; 16] && page.owner == edit.actor,
            PageId::SharedCopy(id) => id != [0; 16],
        };
        if edit.scope.tenant_id != self.session.tenant_id
            || edit.actor != self.session.user_id
            || page.owner <= 0
            || page.section == [0; 16]
            || !valid_page
        {
            return Err(QueueError::ScopeMismatch);
        }
        if edit.base_revision <= 0 {
            return Err(QueueError::InvalidRevision);
        }
        if client_seq <= self.last_seq {
            return Err(QueueError::NonMonotonicSequence);
        }
        if self.pending.len() >= MAX_PENDING {
            return Err(QueueError::QueueFull);
        }
        let draft = Pending {
            page,
            base_revision: edit.base_revision,
            fields: PageDraft::from_fields(edit.fields)?,
        };
        self.pending.insert(client_seq, draft);
        self.last_seq = client_seq;
        Ok(())
    }

    /// Process one exact edit, FIFO within its page. Another page can still
    /// progress if this one is blocked. All failures leave both inputs intact.
    pub fn reconnect(
        &mut self,
        client_seq: u64,
        access: ReconnectAccess,
        head: &mut PageHead,
    ) -> Result<MergeOutcome, QueueError> {
        if access.session.tenant_id != self.session.tenant_id
            || access.session.user_id != self.session.user_id
            || head.scope.tenant_id != self.session.tenant_id
            || access.page != head.scope.key
        {
            return Err(QueueError::ScopeMismatch);
        }
        if access.session.epoch != self.session.epoch {
            return Err(QueueError::StaleSession);
        }
        if !access.can_edit {
            return Err(QueueError::PermissionDenied);
        }
        let draft = self
            .pending
            .get(&client_seq)
            .ok_or(QueueError::NotPending)?;
        if draft.page != access.page {
            return Err(QueueError::ScopeMismatch);
        }
        if self
            .pending
            .range(..client_seq)
            .any(|(_, earlier)| earlier.page == draft.page)
        {
            return Err(QueueError::OutOfOrder);
        }
        let provenance = Provenance {
            source: head.scope,
            actor: self.session.user_id,
            base_revision: draft.base_revision,
            expected_head: head.revision,
        };
        let next = match head.revision.cmp(&draft.base_revision) {
            std::cmp::Ordering::Less => return Err(QueueError::InvalidRevision),
            std::cmp::Ordering::Equal => Some(
                head.revision
                    .checked_add(1)
                    .ok_or(QueueError::RevisionOverflow)?,
            ),
            std::cmp::Ordering::Greater => None,
        };

        // Move the only queued copy after every fallible check has succeeded.
        let local = self
            .pending
            .remove(&client_seq)
            .ok_or(QueueError::NotPending)?
            .fields;
        let action = match next {
            Some(revision) => {
                head.revision = revision;
                MergeAction::FastForward {
                    revision,
                    previous: std::mem::replace(&mut head.fields, local),
                }
            }
            None => MergeAction::ConflictCopy { local },
        };
        Ok(MergeOutcome {
            client_seq,
            provenance,
            action,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::CONTENT_BYTES_MAX;

    const SESSION: Session = Session {
        tenant_id: 2,
        user_id: 7,
        epoch: 4,
    };
    const PAGE: PageKey = PageKey {
        owner: 5,
        section: [1; 16],
        page: PageId::SharedCopy([2; 16]),
    };
    const OTHER: PageKey = PageKey {
        owner: SESSION.user_id,
        page: PageId::PrivateOriginal([3; 16]),
        ..PAGE
    };
    const LOCAL: PageFields<'static> = PageFields {
        title: "Field notes",
        content_json: br#"{"type":"doc", "content":[{"type":"paragraph","content":[{"type":"text","text":"local"}]}]}"#,
        categories: &[],
        color: Some("green"),
    };
    const REMOTE: PageFields<'static> = PageFields {
        title: "Remote",
        content_json: br#"{"type":"doc","content":[]}"#,
        categories: &[],
        color: None,
    };

    fn edit(page: PageKey, base_revision: i64) -> OfflineEdit<'static> {
        OfflineEdit {
            scope: PageScope {
                tenant_id: SESSION.tenant_id,
                key: page,
            },
            actor: SESSION.user_id,
            base_revision,
            fields: LOCAL,
        }
    }

    fn head(page: PageKey, revision: i64) -> PageHead {
        PageHead {
            scope: edit(page, revision).scope,
            revision,
            fields: PageDraft::from_fields(REMOTE).unwrap(),
        }
    }

    fn allow(page: PageKey) -> ReconnectAccess {
        ReconnectAccess {
            session: SESSION,
            page,
            can_edit: true,
        }
    }

    #[test]
    fn queue_requires_a_valid_session_and_positive_sequence() {
        for session in [
            Session {
                tenant_id: 0,
                ..SESSION
            },
            Session {
                user_id: -1,
                ..SESSION
            },
        ] {
            assert_eq!(
                OfflineQueue::new(session).err(),
                Some(QueueError::ScopeMismatch)
            );
        }
        let stale = Session {
            epoch: 0,
            ..SESSION
        };
        assert_eq!(
            OfflineQueue::new(stale).err(),
            Some(QueueError::StaleSession)
        );
        let mut queue = OfflineQueue::new(SESSION).unwrap();
        assert_eq!(
            queue.enqueue(0, edit(PAGE, 1)),
            Err(QueueError::NonMonotonicSequence)
        );
        assert_eq!(queue.pending_count(), 0);
    }

    #[test]
    fn ordered_fast_forwards_preserve_history_and_reject_replay_after_drain() {
        let mut queue = OfflineQueue::new(SESSION).unwrap();
        let mut server = head(PAGE, 6);
        queue.enqueue(4, edit(PAGE, 6)).unwrap();
        for seq in [4, 3] {
            assert_eq!(
                queue.enqueue(seq, edit(OTHER, 6)),
                Err(QueueError::NonMonotonicSequence)
            );
        }
        let mut second = edit(PAGE, 7);
        second.fields.title = "Second draft";
        queue.enqueue(9, second).unwrap();
        assert_eq!(
            queue.reconnect(9, allow(PAGE), &mut server).err(),
            Some(QueueError::OutOfOrder)
        );
        let first = queue.reconnect(4, allow(PAGE), &mut server).unwrap();
        assert_eq!(first.client_seq, 4);
        assert_eq!(first.provenance.expected_head, 6);
        assert!(
            matches!(first.action, MergeAction::FastForward { revision: 7, previous }
            if previous == PageDraft::from_fields(REMOTE).unwrap())
        );
        assert_eq!(server.revision, 7);
        assert!(server.fields == PageDraft::from_fields(LOCAL).unwrap());
        assert_eq!(
            queue.reconnect(4, allow(PAGE), &mut server).err(),
            Some(QueueError::NotPending)
        );
        let next = queue.reconnect(9, allow(PAGE), &mut server).unwrap();
        assert!(matches!(
            next.action,
            MergeAction::FastForward { revision: 8, .. }
        ));
        assert_eq!(server.fields.title, "Second draft");
        assert_eq!(queue.pending_count(), 0);
        assert_eq!(
            queue.enqueue(9, second),
            Err(QueueError::NonMonotonicSequence)
        );
    }

    #[test]
    fn concurrent_edits_yield_distinct_complete_copies_without_bumping_the_head() {
        let mut queue = OfflineQueue::new(SESSION).unwrap();
        let mut server = head(PAGE, i64::MAX);
        for seq in [1, 2] {
            let tags = vec![format!("tag {seq}"), "Résumé".into()];
            let draft = OfflineEdit {
                fields: PageFields {
                    categories: &tags,
                    ..LOCAL
                },
                ..edit(PAGE, 6)
            };
            queue.enqueue(seq, draft).unwrap();
        }
        for seq in [1, 2] {
            let outcome = queue.reconnect(seq, allow(PAGE), &mut server).unwrap();
            assert_eq!(outcome.client_seq, seq);
            assert_eq!(
                outcome.provenance,
                Provenance {
                    source: server.scope,
                    actor: SESSION.user_id,
                    base_revision: 6,
                    expected_head: i64::MAX,
                }
            );
            let MergeAction::ConflictCopy { local } = outcome.action else {
                panic!("a divergent edit must produce a sibling");
            };
            assert_eq!(local.title, LOCAL.title);
            assert_eq!(local.content_json, LOCAL.content_json);
            assert_eq!(local.color.as_deref(), LOCAL.color);
            assert_eq!(local.categories, [format!("tag {seq}"), "Résumé".into()]);
            assert_eq!(server.revision, i64::MAX);
            assert!(server.fields == PageDraft::from_fields(REMOTE).unwrap());
        }
        assert_eq!(queue.pending_count(), 0);
    }

    #[test]
    fn revoked_or_stale_access_cannot_save_or_copy_and_other_pages_still_sync() {
        let mut queue = OfflineQueue::new(SESSION).unwrap();
        queue.enqueue(1, edit(PAGE, 6)).unwrap();
        queue.enqueue(2, edit(OTHER, 6)).unwrap();
        for revision in [6, 7] {
            let mut server = head(PAGE, revision);
            let denied = ReconnectAccess {
                can_edit: false,
                ..allow(PAGE)
            };
            assert_eq!(
                queue.reconnect(1, denied, &mut server).err(),
                Some(QueueError::PermissionDenied)
            );
            for epoch in [0, 3, 5] {
                let mut stale = allow(PAGE);
                stale.session.epoch = epoch;
                assert_eq!(
                    queue.reconnect(1, stale, &mut server).err(),
                    Some(QueueError::StaleSession)
                );
            }
            assert_eq!(queue.pending_count(), 2);
            assert_eq!(server.revision, revision);
            assert!(server.fields == PageDraft::from_fields(REMOTE).unwrap());
        }
        let mut other = head(OTHER, 6);
        let outcome = queue.reconnect(2, allow(OTHER), &mut other).unwrap();
        assert!(matches!(outcome.action, MergeAction::FastForward { .. }));
        assert_eq!(queue.pending_count(), 1);
        let mut server = head(PAGE, 7);
        let recovered = queue.reconnect(1, allow(PAGE), &mut server).unwrap();
        assert!(
            matches!(recovered.action, MergeAction::ConflictCopy { local }
            if local == PageDraft::from_fields(LOCAL).unwrap())
        );
    }

    #[test]
    fn session_grant_head_and_queued_edit_must_all_agree_on_scope() {
        let mut queue = OfflineQueue::new(SESSION).unwrap();
        let mut foreign = edit(PAGE, 1);
        foreign.scope.tenant_id = 8;
        for bad in [
            foreign,
            OfflineEdit {
                actor: 8,
                ..edit(PAGE, 1)
            },
            edit(PageKey { owner: 8, ..OTHER }, 1),
            edit(
                PageKey {
                    page: PageId::SharedCopy([0; 16]),
                    ..PAGE
                },
                1,
            ),
            edit(
                PageKey {
                    section: [0; 16],
                    ..PAGE
                },
                1,
            ),
        ] {
            assert_eq!(queue.enqueue(1, bad), Err(QueueError::ScopeMismatch));
        }
        queue.enqueue(1, edit(PAGE, 1)).unwrap();
        let mut server = head(PAGE, 1);
        for session in [
            Session {
                user_id: 8,
                ..SESSION
            },
            Session {
                tenant_id: 8,
                ..SESSION
            },
        ] {
            let access = ReconnectAccess {
                session,
                ..allow(PAGE)
            };
            assert_eq!(
                queue.reconnect(1, access, &mut server).err(),
                Some(QueueError::ScopeMismatch)
            );
        }
        server.scope.tenant_id = 8;
        assert_eq!(
            queue.reconnect(1, allow(PAGE), &mut server).err(),
            Some(QueueError::ScopeMismatch)
        );
        for page in [
            OTHER,
            PageKey { owner: 8, ..PAGE },
            PageKey {
                section: [8; 16],
                ..PAGE
            },
            PageKey {
                page: PageId::PrivateOriginal([2; 16]),
                ..PAGE
            },
        ] {
            let mut wrong = head(page, 1);
            for grant in [PAGE, page] {
                assert_eq!(
                    queue.reconnect(1, allow(grant), &mut wrong).err(),
                    Some(QueueError::ScopeMismatch)
                );
            }
            assert_eq!(wrong.revision, 1);
        }
        assert_eq!(queue.pending_count(), 1);
    }

    #[test]
    fn invalid_drafts_cannot_consume_a_sequence_or_enter_a_conflict_copy() {
        let mut queue = OfflineQueue::new(SESSION).unwrap();
        let mut draft = edit(PAGE, 6);
        for body in [
            br#"{"type":"doc","content":[],"mail_ref":"private"}"#.as_slice(),
            br#"{"type":"doc","content":[],"content":[]}"#,
        ] {
            draft.fields.content_json = body;
            assert_eq!(queue.enqueue(1, draft), Err(QueueError::InvalidDraft));
            assert_eq!(queue.pending_count(), 0);
        }
        queue.enqueue(1, edit(PAGE, 6)).unwrap();
        let mut server = head(PAGE, 7);
        let outcome = queue.reconnect(1, allow(PAGE), &mut server).unwrap();
        assert!(matches!(
            outcome.action,
            MergeAction::ConflictCopy { local } if local.content_json == LOCAL.content_json
        ));
        assert_eq!(server.revision, 7);
    }

    #[test]
    fn invalid_inputs_and_exhausted_counters_do_not_lose_drafts() {
        let mut queue = OfflineQueue::new(SESSION).unwrap();
        assert_eq!(
            queue.enqueue(1, edit(PAGE, 0)),
            Err(QueueError::InvalidRevision)
        );
        let oversized = vec![0; CONTENT_BYTES_MAX + 1];
        let bad = OfflineEdit {
            fields: PageFields {
                content_json: &oversized,
                ..LOCAL
            },
            ..edit(PAGE, 1)
        };
        assert_eq!(queue.enqueue(1, bad), Err(QueueError::DraftTooLarge));
        let mut bad_color = edit(PAGE, 1);
        bad_color.fields.color = Some("unknown");
        assert_eq!(queue.enqueue(1, bad_color), Err(QueueError::InvalidColor));
        queue.enqueue(1, edit(PAGE, i64::MAX)).unwrap();
        queue.enqueue(u64::MAX, edit(OTHER, 1)).unwrap();
        assert_eq!(
            queue.enqueue(2, edit(OTHER, 1)),
            Err(QueueError::NonMonotonicSequence)
        );
        for (revision, error) in [
            (0, QueueError::InvalidRevision),
            (i64::MAX - 1, QueueError::InvalidRevision),
            (i64::MAX, QueueError::RevisionOverflow),
        ] {
            let mut server = head(PAGE, revision);
            assert_eq!(
                queue.reconnect(1, allow(PAGE), &mut server).err(),
                Some(error)
            );
            assert_eq!(server.revision, revision);
            assert!(server.fields == PageDraft::from_fields(REMOTE).unwrap());
            assert_eq!(queue.pending_count(), 2);
        }
    }

    #[test]
    fn full_queue_never_evicts_or_consumes_the_rejected_sequence() {
        let mut queue = OfflineQueue::new(SESSION).unwrap();
        for seq in 1..=MAX_PENDING as u64 {
            queue.enqueue(seq, edit(PAGE, 1)).unwrap();
        }
        assert_eq!(
            queue.enqueue(u64::MAX, edit(OTHER, 1)),
            Err(QueueError::QueueFull)
        );
        let mut server = head(PAGE, 1);
        let outcome = queue.reconnect(1, allow(PAGE), &mut server).unwrap();
        assert_eq!(outcome.client_seq, 1);
        queue.enqueue(u64::MAX, edit(OTHER, 1)).unwrap();
        assert_eq!(queue.pending_count(), MAX_PENDING);
    }
}
