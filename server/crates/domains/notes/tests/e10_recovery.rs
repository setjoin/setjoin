#![forbid(unsafe_code)]

use serde_json::json;
use setjoin_notes::canonical::{NotesError, FILES_MAX, SEARCH_SNIPPET_MAX};
use setjoin_notes::notes_workspace_facade::{MAX_GRANTS, MAX_MAIL_REFS};
use setjoin_notes::recovery::{
    Grants, LiveAccess, PageHistory, PageId, PageKey, Policy, Protection, RecoveryError, Revision,
    Role,
};
use std::collections::BTreeSet;

const OWNER: i64 = 11;
const MEMBER: i64 = 22;
const PRIVATE: PageId = PageId::PrivateOriginal([1; 16]);
const SHARED: PageId = PageId::SharedCopy([1; 16]);
const MAIL: [u8; 16] = [1; 16];

fn access(page: PageId) -> LiveAccess {
    LiveAccess {
        key: PageKey {
            owner: OWNER,
            section: [2; 16],
            page,
        },
        actor: OWNER,
        protection: Protection::Open,
        grants: Grants::new(),
        policy: Policy::Clear,
        readable_mail: BTreeSet::new(),
    }
}

fn revision(number: i64, text: &str) -> Revision {
    Revision {
        number,
        deleted: false,
        grants: Grants::new(),
        policy: Policy::Clear,
        title: format!("Version {number}"),
        body: json!({
            "type": "doc",
            "content": [{
                "type": "paragraph",
                "content": [{ "type": "text", "text": text }]
            }]
        }),
        attachments: vec![[3; 16]],
        mail_refs: Vec::new(),
    }
}

#[test]
fn restore_appends_after_the_head_and_preserves_newer_work() -> Result<(), RecoveryError> {
    let live = access(PRIVATE);
    let old = revision(2, "Draft");
    let mut new = revision(7, "Reviewed");
    new.attachments.clear();
    let mut history = PageHistory::load(live.key, vec![old, new])?;

    let diff = history.compare(&live, 2, 7)?;
    assert!(diff.content_changed());
    assert_eq!(diff.before.title, "Version 2");
    assert_eq!(diff.after.preview, "Reviewed");
    assert_eq!(history.restore(&live, 7, 2)?, 8);
    let restored = history.current(&live)?;
    assert_eq!(restored.number, 8);
    assert_eq!(restored.restored_from, Some(2));
    assert_eq!(restored.attachments, &[[3; 16]]);
    assert!(!history.compare(&live, 2, 8)?.content_changed());
    assert_eq!(history.cached(&live, 7), Err(RecoveryError::Unavailable));

    assert_eq!(history.restore(&live, 8, 7)?, 9);
    let latest = history.cached(&live, 9)?;
    assert_eq!(latest.search_text, "Reviewed");
    assert!(latest.attachments.is_empty());
    assert!(!history.compare(&live, 7, 9)?.content_changed());
    Ok(())
}

#[test]
fn deleted_payload_is_only_visible_in_history_until_restored() -> Result<(), RecoveryError> {
    let live = access(PRIVATE);
    let mut deleted = revision(5, "Retained draft");
    deleted.deleted = true;
    let mut history = PageHistory::load(live.key, vec![revision(4, "Earlier"), deleted])?;
    assert_eq!(history.current(&live), Err(RecoveryError::Unavailable));
    assert_eq!(history.cached(&live, 5), Err(RecoveryError::Unavailable));

    assert_eq!(history.restore(&live, 5, 5)?, 6);
    let diff = history.compare(&live, 5, 6)?;
    assert!(diff.before.deleted);
    assert!(!diff.after.deleted);
    assert!(!diff.content_changed());
    assert_eq!(history.current(&live)?.preview, "Retained draft");
    assert_eq!(history.restore(&live, 6, 4)?, 7);
    assert_eq!(history.restore(&live, 7, 5)?, 8);
    assert_eq!(history.current(&live)?.restored_from, Some(5));
    Ok(())
}

#[test]
fn deleted_revisions_require_bounded_distinct_nonzero_references() -> Result<(), RecoveryError> {
    let mut live = access(PRIVATE);
    let ids = |count| (1..=count).map(u128::to_be_bytes).collect::<Vec<_>>();
    let mut deleted = revision(2, "Retained");
    deleted.deleted = true;
    deleted.attachments = ids(FILES_MAX as u128);
    deleted.mail_refs = ids(MAX_MAIL_REFS as u128);
    live.readable_mail.extend(deleted.mail_refs.iter().copied());
    let mut history = PageHistory::load(live.key, vec![deleted.clone()])?;
    assert_eq!(history.restore(&live, 2, 2)?, 3);
    let restored = history.current(&live)?;
    assert_eq!(restored.attachments, deleted.attachments.as_slice());
    assert_eq!(restored.mail_refs, deleted.mail_refs);

    for (files, mail) in [
        (ids(FILES_MAX as u128 + 1), vec![]),
        (vec![], ids(MAX_MAIL_REFS as u128 + 1)),
        (vec![[0; 16]], vec![]),
        (vec![], vec![[0; 16]]),
        (vec![[3; 16]; 2], vec![]),
        (vec![], vec![MAIL; 2]),
    ] {
        deleted.attachments = files;
        deleted.mail_refs = mail;
        assert!(matches!(
            PageHistory::load(live.key, vec![deleted.clone(), revision(3, "Current")]),
            Err(RecoveryError::InvalidHistory)
        ));
    }
    Ok(())
}

#[test]
fn recovery_bounds_historical_and_live_grants_before_projection() -> Result<(), RecoveryError> {
    let mut live = access(SHARED);
    live.grants = (MEMBER..)
        .take(MAX_GRANTS)
        .map(|id| (id, Role::Reader))
        .collect();
    let mut deleted = revision(1, "Retained");
    deleted.deleted = true;
    deleted.grants.clone_from(&live.grants);
    let mut head = revision(2, "Current");
    head.grants.clone_from(&live.grants);
    let mut oversized = deleted.clone();
    oversized.grants.insert(MEMBER - 1, Role::Reader);
    assert!(matches!(
        PageHistory::load(live.key, vec![oversized, head.clone()]),
        Err(RecoveryError::InvalidHistory)
    ));

    let mut history = PageHistory::load(live.key, vec![deleted, head])?;
    assert_eq!(history.cached(&live, 2)?.search_text, "Current");
    live.grants.insert(MEMBER - 1, Role::Reader);
    assert_eq!(history.cached(&live, 2), Err(RecoveryError::Unavailable));
    assert_eq!(
        history.compare(&live, 1, 2),
        Err(RecoveryError::Unavailable)
    );
    live.grants.remove(&(MEMBER - 1));
    assert_eq!(history.restore(&live, 2, 1)?, 3);
    Ok(())
}

#[test]
fn oversized_live_mail_grants_cannot_restore_a_deleted_head() -> Result<(), RecoveryError> {
    let mut live = access(PRIVATE);
    let mut deleted = revision(1, "Retained");
    deleted.deleted = true;
    deleted.mail_refs.push(MAIL);
    let mut history = PageHistory::load(live.key, vec![deleted])?;
    live.readable_mail.insert(MAIL);
    live.readable_mail
        .extend((1..=MAX_MAIL_REFS as u128).map(u128::to_be_bytes));
    assert_eq!(
        history.restore(&live, 1, 1),
        Err(RecoveryError::Unavailable)
    );
    live.readable_mail.remove(&1_u128.to_be_bytes());
    assert_eq!(history.restore(&live, 1, 1)?, 2);
    assert_eq!(history.current(&live)?.mail_refs, [MAIL]);
    Ok(())
}

#[test]
fn relock_hides_every_surface_even_on_a_warm_cache_hit() -> Result<(), RecoveryError> {
    let mut live = access(PRIVATE);
    let text = "稿".repeat(SEARCH_SNIPPET_MAX + 1);
    let mut history = PageHistory::load(live.key, vec![revision(1, "Old"), revision(2, &text)])?;
    live.protection = Protection::UnlockedFor(OWNER);
    let hit = history.cached(&live, 2)?;
    assert_eq!(hit.title, "Version 2");
    assert_eq!(hit.preview, "稿".repeat(SEARCH_SNIPPET_MAX));
    assert_eq!(hit.search_text, text);
    assert_eq!(hit.attachments, &[[3; 16]]);

    for protection in [Protection::Locked, Protection::UnlockedFor(MEMBER)] {
        live.protection = protection;
        assert_eq!(history.current(&live), Err(RecoveryError::Unavailable));
        assert_eq!(history.cached(&live, 2), Err(RecoveryError::Unavailable));
        assert_eq!(
            history.compare(&live, 1, 2),
            Err(RecoveryError::Unavailable)
        );
        assert_eq!(
            history.restore(&live, 2, 1),
            Err(RecoveryError::Unavailable)
        );
    }
    live.protection = Protection::UnlockedFor(OWNER);
    assert_eq!(history.current(&live)?.number, 2);
    Ok(())
}

#[test]
fn page_identity_and_historical_access_are_independent() -> Result<(), RecoveryError> {
    let mut live = access(SHARED);
    let mut head = revision(2, "Shared");
    head.grants.insert(MEMBER, Role::Editor);
    let mut history = PageHistory::load(live.key, vec![revision(1, "Restricted"), head])?;
    let mut wrong_section = live.key;
    wrong_section.section = [9; 16];
    let mut wrong_owner = live.key;
    wrong_owner.owner = MEMBER;
    for key in [access(PRIVATE).key, wrong_section, wrong_owner] {
        live.key = key;
        assert_eq!(history.current(&live), Err(RecoveryError::Unavailable));
        assert_eq!(
            history.restore(&live, 2, 1),
            Err(RecoveryError::Unavailable)
        );
    }

    live.key = access(SHARED).key;
    live.grants.insert(MEMBER, Role::Editor);
    assert_eq!(
        history.restore(&live, 2, 1),
        Err(RecoveryError::AccessExpansion)
    );
    live.actor = MEMBER;
    assert_eq!(history.cached(&live, 2)?.search_text, "Shared");
    assert_eq!(
        history.compare(&live, 2, 1),
        Err(RecoveryError::Unavailable)
    );
    assert_eq!(
        history.restore(&live, 2, 1),
        Err(RecoveryError::Unavailable)
    );
    live.grants.clear();
    assert_eq!(history.cached(&live, 2), Err(RecoveryError::Unavailable));
    Ok(())
}

#[test]
fn restore_rejects_promotions_and_preserves_revocations() -> Result<(), RecoveryError> {
    let mut live = access(SHARED);
    let mut old = revision(1, "First");
    old.grants.insert(MEMBER, Role::Reader);
    let mut head = revision(2, "Second");
    head.grants.insert(MEMBER, Role::Editor);
    let mut history = PageHistory::load(live.key, vec![old, head])?;
    live.grants.insert(MEMBER, Role::Editor);
    assert_eq!(
        history.restore(&live, 2, 1),
        Err(RecoveryError::AccessExpansion)
    );
    live.actor = MEMBER;
    assert!(history.compare(&live, 1, 2)?.content_changed());
    assert_eq!(history.restore(&live, 2, 1), Err(RecoveryError::Forbidden));

    live.actor = OWNER;
    live.grants.clear();
    assert_eq!(history.restore(&live, 2, 1)?, 3);
    live.grants.insert(MEMBER, Role::Reader);
    live.actor = MEMBER;
    assert_eq!(history.current(&live), Err(RecoveryError::Unavailable));
    Ok(())
}

#[test]
fn a_shared_editor_needs_current_edit_rights_too() -> Result<(), RecoveryError> {
    let mut live = access(SHARED);
    let mut old = revision(1, "First");
    let mut new = revision(2, "Second");
    old.grants.insert(MEMBER, Role::Editor);
    new.grants.insert(MEMBER, Role::Editor);
    let mut history = PageHistory::load(live.key, vec![old, new])?;
    live.actor = MEMBER;
    live.grants.insert(MEMBER, Role::Reader);
    assert_eq!(history.current(&live)?.preview, "Second");
    assert_eq!(history.restore(&live, 2, 1), Err(RecoveryError::Forbidden));
    live.grants.insert(MEMBER, Role::Editor);
    assert_eq!(history.restore(&live, 2, 1)?, 3);
    assert_eq!(history.current(&live)?.preview, "First");
    Ok(())
}

#[test]
fn mail_is_filtered_before_comparison_and_rechecked_on_cache_hits() -> Result<(), RecoveryError> {
    let mut live = access(PRIVATE);
    let old = revision(1, "Note only");
    let mut linked = old.clone();
    linked.number = 2;
    linked.mail_refs.push(MAIL);
    let mut history = PageHistory::load(live.key, vec![old, linked])?;
    assert!(!history.compare(&live, 1, 2)?.content_changed());
    live.readable_mail.insert(MAIL);
    assert!(history.compare(&live, 1, 2)?.content_changed());
    assert_eq!(history.cached(&live, 2)?.mail_refs, vec![MAIL]);
    live.readable_mail.clear();
    assert!(history.cached(&live, 2)?.mail_refs.is_empty());
    assert_eq!(history.restore(&live, 2, 1)?, 3);
    assert_eq!(history.restore(&live, 3, 2), Err(RecoveryError::Forbidden));
    live.readable_mail.insert(MAIL);
    assert_eq!(history.restore(&live, 3, 2)?, 4);
    assert_eq!(history.current(&live)?.mail_refs, vec![MAIL]);
    Ok(())
}

#[test]
fn live_head_and_source_policies_each_block_restore() -> Result<(), RecoveryError> {
    use Policy::{Clear, LegalHold, Retention};

    for block in [Retention, LegalHold] {
        for (page, head, source) in [
            (block, Clear, Clear),
            (Clear, block, Clear),
            (Clear, Clear, block),
        ] {
            let mut live = access(PRIVATE);
            live.policy = page;
            let mut old = revision(1, "Old");
            old.policy = source;
            let mut latest = revision(2, "Current");
            latest.policy = head;
            let mut history = PageHistory::load(live.key, vec![old, latest])?;
            assert_eq!(
                history.restore(&live, 2, 1),
                Err(RecoveryError::PolicyBlocked(block))
            );
            assert_eq!(history.current(&live)?.number, 2);
            assert_eq!(history.compare(&live, 1, 2)?.before.preview, "Old");
        }
    }
    Ok(())
}

#[test]
fn failed_requests_never_advance_or_wrap_the_head() -> Result<(), RecoveryError> {
    let live = access(PRIVATE);
    let last = i64::MAX;
    let revisions = vec![revision(1, "Old"), revision(last, "New")];
    let mut history = PageHistory::load(live.key, revisions)?;
    for (expected, source, error) in [
        (1, 1, RecoveryError::StaleRevision),
        (last, 2, RecoveryError::Unavailable),
        (last, last, RecoveryError::AlreadyCurrent),
        (last, 1, RecoveryError::RevisionOverflow),
    ] {
        assert_eq!(history.restore(&live, expected, source), Err(error));
        assert_eq!(history.current(&live)?.number, last);
    }
    Ok(())
}

#[test]
fn invalid_history_is_rejected_before_use() {
    let key = access(PRIVATE).key;
    let mut shared = revision(1, "Private");
    shared.grants.insert(MEMBER, Role::Reader);
    for revisions in [
        vec![],
        vec![shared],
        vec![revision(0, "Zero")],
        vec![revision(1, "Old"), revision(1, "Duplicate")],
        vec![revision(2, "New"), revision(1, "Out of order")],
    ] {
        assert!(matches!(
            PageHistory::load(key, revisions),
            Err(RecoveryError::InvalidHistory)
        ));
    }
    let mut invalid = revision(1, "Invalid");
    invalid.body = json!(null);
    assert!(matches!(
        PageHistory::load(key, vec![invalid]),
        Err(RecoveryError::InvalidContent(NotesError::InvalidDocument))
    ));
}
