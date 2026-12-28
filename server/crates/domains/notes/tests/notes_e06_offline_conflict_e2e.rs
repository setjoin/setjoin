//! E06 (#1110) in-memory offline edits, conflict review and retry receipts.

use setjoin_notes::{
    canonical::NotesError,
    conflict_merge_plan::{OfflineEdit, PageFields, PageScope, Provenance},
    note_offline_merge::{
        MergeAction, OfflineQueue, PageDraft, PageHead, QueueError, ReconnectAccess, Session,
    },
    recovery::{PageId, PageKey},
    stage_b_guard::{Disposition, Outcome, Receipt, RecoveryLedger, Version},
};

const EDITOR: ReconnectAccess = ReconnectAccess {
    session: Session {
        tenant_id: 11,
        user_id: 22,
        epoch: 3,
    },
    page: PageKey {
        owner: 33,
        section: [4; 16],
        page: PageId::SharedCopy([5; 16]),
    },
    can_edit: true,
};
const OP: [u8; 16] = [6; 16];
const ORIGINAL: PageFields<'static> = PageFields {
    title: "Site visit",
    content_json: br#"{"type":"doc","content":[]}"#,
    categories: &[],
    color: None,
};
const LOCAL: PageFields<'static> = PageFields {
    title: "Field notes",
    content_json: br#"{"type":"doc", "content":[{"type":"paragraph","content":[{"type":"text","text":"Bring samples"}]}]}"#,
    color: Some("green"),
    ..ORIGINAL
};
const REMOTE: PageFields<'static> = PageFields {
    title: "Confirmed visit",
    content_json: br#"{"type":"doc","content":[{"type":"paragraph","content":[{"type":"text","text":"Meet at noon"}]}]}"#,
    color: Some("blue"),
    ..ORIGINAL
};

fn initial_head() -> PageHead {
    PageHead {
        scope: PageScope {
            tenant_id: EDITOR.session.tenant_id,
            key: EDITOR.page,
        },
        revision: 7,
        fields: PageDraft::from_fields(ORIGINAL).unwrap(),
    }
}

fn fields(draft: &PageDraft) -> PageFields<'_> {
    PageFields {
        title: &draft.title,
        content_json: &draft.content_json,
        categories: &draft.categories,
        color: draft.color.as_deref(),
    }
}

fn assert_fields(actual: &PageDraft, expected: PageFields<'_>) {
    assert_eq!(actual.title, expected.title);
    assert_eq!(actual.content_json, expected.content_json);
    assert_eq!(actual.categories, expected.categories);
    assert_eq!(actual.color.as_deref(), expected.color);
}

#[test]
fn two_editors_reconnect_and_keep_the_late_draft_once() -> Result<(), NotesError> {
    let mut head = initial_head();
    let base = Version::capture(&head)?;
    let owner = ReconnectAccess {
        session: Session {
            user_id: EDITOR.page.owner,
            ..EDITOR.session
        },
        ..EDITOR
    };
    let tags = ["Travel".to_owned(), "Follow up".to_owned()];
    let edit = OfflineEdit {
        scope: head.scope,
        actor: EDITOR.session.user_id,
        base_revision: base.revision,
        fields: PageFields {
            categories: &tags,
            ..LOCAL
        },
    };
    let mut editor_queue = OfflineQueue::new(EDITOR.session).unwrap();
    editor_queue.enqueue(12, edit).unwrap();
    let mut owner_queue = OfflineQueue::new(owner.session).unwrap();
    owner_queue
        .enqueue(
            1,
            OfflineEdit {
                actor: owner.session.user_id,
                fields: REMOTE,
                ..edit
            },
        )
        .unwrap();

    let first = owner_queue.reconnect(1, owner, &mut head).unwrap();
    let MergeAction::FastForward { revision, previous } = first.action else {
        panic!("the first editor still has the observed base");
    };
    assert_eq!(revision, 8);
    assert_eq!(head.revision, revision);
    assert_fields(&previous, ORIGINAL);
    assert_fields(&head.fields, REMOTE);
    let reviewed = Version::capture(&head)?;

    let revoked = ReconnectAccess {
        can_edit: false,
        ..EDITOR
    };
    assert_eq!(
        editor_queue.reconnect(12, revoked, &mut head).err(),
        Some(QueueError::PermissionDenied)
    );
    assert_eq!(editor_queue.pending_count(), 1);
    assert_eq!(Version::capture(&head)?, reviewed);

    let late = editor_queue.reconnect(12, EDITOR, &mut head).unwrap();
    assert_eq!(late.client_seq, 12);
    assert_eq!(
        late.provenance,
        Provenance {
            source: edit.scope,
            actor: edit.actor,
            base_revision: 7,
            expected_head: 8,
        }
    );
    let MergeAction::ConflictCopy { local: queued } = late.action else {
        panic!("a stale edit must preserve the owner's save");
    };
    assert_fields(&queued, edit.fields);
    assert_eq!(editor_queue.pending_count(), 0);
    assert_eq!(
        editor_queue.reconnect(12, EDITOR, &mut head).err(),
        Some(QueueError::NotPending)
    );

    let mut ledger = RecoveryLedger::new(&EDITOR)?;
    let review = ledger.reconnect(&EDITOR, &mut head, OP, base, fields(&queued))?;
    let Outcome::Conflict { current, local } = review else {
        panic!("the offline edit needs review");
    };
    assert_eq!(current, reviewed);
    assert_fields(local, edit.fields);
    let kept = ledger.resolve(&EDITOR, &mut head, OP, current, Disposition::KeepBoth)?;
    let Outcome::KeepBoth { local } = kept else {
        panic!("expected the complete sibling draft");
    };
    assert_fields(&local, edit.fields);
    assert!(matches!(
        ledger.resolve(&EDITOR, &mut head, OP, current, Disposition::KeepBoth)?,
        Outcome::Replay(Receipt::KeptBoth)
    ));
    assert_eq!(Version::capture(&head)?, reviewed);
    assert_fields(&head.fields, REMOTE);
    Ok(())
}

#[test]
fn a_changed_head_requires_fresh_review_before_merging_once() -> Result<(), NotesError> {
    let mut head = initial_head();
    let base = Version::capture(&head)?;
    let mut ledger = RecoveryLedger::new(&EDITOR)?;
    head.revision += 1;
    let tags = ["Travel".to_owned(), "Planning".to_owned()];
    let remote = PageFields {
        categories: &tags,
        ..REMOTE
    };
    head.fields = PageDraft::from_fields(remote).unwrap();
    let Outcome::Conflict { current, .. } =
        ledger.reconnect(&EDITOR, &mut head, OP, base, LOCAL)?
    else {
        panic!("the remote revision advanced");
    };
    assert_eq!(current, Version::capture(&head)?);

    // Reordering categories alone invalidates the reviewed digest.
    head.fields.categories.reverse();
    let latest = Version::capture(&head)?;
    assert_eq!(latest.revision, current.revision);
    assert_ne!(latest.digest, current.digest);
    assert_eq!(
        ledger
            .resolve(&EDITOR, &mut head, OP, current, Disposition::Merge(LOCAL))
            .err(),
        Some(NotesError::PreconditionFailed)
    );
    assert_eq!(Version::capture(&head)?, latest);
    let Outcome::Conflict { current, local } =
        ledger.reconnect(&EDITOR, &mut head, OP, base, LOCAL)?
    else {
        panic!("a failed resolution must leave the draft available");
    };
    assert_eq!(current, latest);
    assert_fields(local, LOCAL);

    let reordered = ["Planning".to_owned(), "Travel".to_owned()];
    let reviewed = PageFields {
        categories: &reordered,
        ..REMOTE
    };
    let merged = PageFields {
        title: LOCAL.title,
        content_json: br#"{"type":"doc","content":[
            {"type":"paragraph","content":[{"type":"text","text":"Meet at noon"}]},
            {"type":"paragraph","content":[{"type":"text","text":"Bring samples"}]}
        ]}"#,
        ..reviewed
    };
    let choice = Disposition::Merge(merged);
    let Outcome::Saved {
        receipt: Receipt::Merged(saved),
        previous,
    } = ledger.resolve(&EDITOR, &mut head, OP, current, choice)?
    else {
        panic!("expected one reviewed merge");
    };
    assert_eq!(saved.revision, 9);
    assert_eq!(Version::capture(&head)?, saved);
    assert_fields(&head.fields, merged);
    assert_fields(&previous, reviewed);
    assert!(matches!(
        ledger.resolve(&EDITOR, &mut head, OP, current, choice)?,
        Outcome::Replay(Receipt::Merged(version)) if version == saved
    ));
    assert_eq!(
        ledger
            .resolve(&EDITOR, &mut head, OP, current, Disposition::Merge(LOCAL))
            .err(),
        Some(NotesError::IdempotencyConflict)
    );
    assert_eq!(Version::capture(&head)?, saved);
    Ok(())
}

#[test]
fn only_the_original_session_can_discard_a_pending_conflict() -> Result<(), NotesError> {
    let mut head = initial_head();
    let base = Version::capture(&head)?;
    let mut ledger = RecoveryLedger::new(&EDITOR)?;
    head.fields.color = Some("purple".into());
    let reviewed = Version::capture(&head)?;
    let Outcome::Conflict { current, local } =
        ledger.reconnect(&EDITOR, &mut head, OP, base, LOCAL)?
    else {
        panic!("matching revision numbers cannot override a changed digest");
    };
    assert_eq!(current, reviewed);
    assert_fields(local, LOCAL);

    let mut other_session = EDITOR;
    other_session.session.epoch += 1;
    assert_eq!(
        ledger
            .resolve(&other_session, &mut head, OP, current, Disposition::Discard)
            .err(),
        Some(NotesError::NotFound)
    );
    assert!(matches!(
        ledger.resolve(&EDITOR, &mut head, OP, current, Disposition::Discard)?,
        Outcome::Discarded
    ));
    assert!(matches!(
        ledger.reconnect(&EDITOR, &mut head, OP, base, LOCAL)?,
        Outcome::Replay(Receipt::Discarded)
    ));
    assert_eq!(Version::capture(&head)?, reviewed);
    Ok(())
}
