//! E10 (#1113) in-memory recovery across sessions sharing one protected page.

use serde_json::json;
use setjoin_notes::conflict_merge_plan::PageScope;
use setjoin_notes::protected_section_restore::{
    Access, ProtectedPage, ProtectedSection, SectionGrant, UnlockHandle,
};
use setjoin_notes::recovery::{
    Grants, LiveAccess, PageId, PageKey, Policy, Protection, RecoveryError, Revision, Role,
};
use setjoin_notes::section_password_lock::{Activity, LockError, PasswordVerifier};
use std::time::Duration;

const EDITOR: SectionGrant = SectionGrant {
    tenant_id: 11,
    owner: 22,
    section: [3; 16],
    actor: 44,
    generation: 7,
};
const READER: i64 = 55;
const SCOPE: PageScope = PageScope {
    tenant_id: EDITOR.tenant_id,
    key: PageKey {
        owner: EDITOR.owner,
        section: EDITOR.section,
        page: PageId::SharedCopy([6; 16]),
    },
};
const MAIL: [u8; 16] = [7; 16];
const ATTACHMENT: [u8; 16] = [8; 16];
const TTL: Duration = Duration::from_secs(10);

struct TestVerifier;

impl PasswordVerifier for TestVerifier {
    fn verify_constant_time(&self, candidate: &[u8]) -> bool {
        matches!(candidate, [1])
    }
}

fn session(grant: SectionGrant) -> (ProtectedSection<TestVerifier>, UnlockHandle) {
    let mut section = ProtectedSection::new(grant, TTL, TestVerifier).expect("valid grant");
    let handle = section
        .unlock(Duration::ZERO, &[1])
        .expect("initial unlock");
    (section, handle)
}

fn access(handle: &UnlockHandle, seconds: u64) -> Access<'_> {
    Access {
        handle,
        now: Duration::from_secs(seconds),
        activity: Activity::User,
        tenant_id: SCOPE.tenant_id,
        grant_generation: EDITOR.generation,
        live: LiveAccess {
            key: SCOPE.key,
            actor: EDITOR.actor,
            protection: Protection::UnlockedFor(EDITOR.actor),
            grants: Grants::from([(EDITOR.actor, Role::Editor)]),
            policy: Policy::Clear,
            readable_mail: [MAIL].into(),
        },
    }
}

fn page() -> Result<ProtectedPage, RecoveryError> {
    let revision = |number, title: &str, text: &str| Revision {
        number,
        deleted: false,
        grants: Grants::from([(EDITOR.actor, Role::Editor), (READER, Role::Reader)]),
        policy: Policy::Clear,
        title: title.into(),
        body: json!({"type": "doc", "content": [{
            "type": "paragraph", "content": [{"type": "text", "text": text}]
        }]}),
        attachments: vec![],
        mail_refs: vec![],
    };
    let mut draft = revision(2, "Draft", "Meet   Monday");
    draft.attachments.push(ATTACHMENT);
    draft.mail_refs.push(MAIL);
    let reviewed = revision(7, "Reviewed", "Meet Tuesday");
    ProtectedPage::load(SCOPE, vec![draft, reviewed])
}

#[test]
fn two_sessions_can_restore_in_sequence_without_losing_newer_work() -> Result<(), RecoveryError> {
    let mut page = page()?;
    let (mut first, a) = session(EDITOR);
    let (mut second, b) = session(EDITOR);
    second.diff_versions(&page, access(&b, 1), 2, 7, |diff| {
        assert!(diff.content_changed());
        assert_eq!(diff.before.title, "Draft");
        assert_eq!(diff.after.preview, "Meet Tuesday");
    })?;

    assert_eq!(first.restore_version(&mut page, access(&a, 2), 7, 2)?, 8);
    assert_eq!(
        second.restore_version(&mut page, access(&b, 3), 7, 2),
        Err(RecoveryError::StaleRevision)
    );
    second.diff_versions(&page, access(&b, 4), 2, 8, |diff| {
        assert!(!diff.content_changed());
        assert_eq!(diff.before.restored_from, None);
        let restored = diff.after;
        assert_eq!(restored.number, 8);
        assert_eq!(restored.restored_from, Some(2));
        assert!(!restored.deleted);
        assert_eq!(restored.title, "Draft");
        assert_eq!(
            restored.body["content"][0]["content"][0]["text"],
            "Meet   Monday"
        );
        assert_eq!(restored.preview, "Meet Monday");
        assert_eq!(restored.search_text, "Meet Monday");
        assert_eq!(restored.attachments, &[ATTACHMENT]);
        assert_eq!(restored.mail_refs, [MAIL]);
    })?;

    assert_eq!(second.restore_version(&mut page, access(&b, 5), 8, 7)?, 9);
    first.diff_versions(&page, access(&a, 6), 7, 9, |diff| {
        assert!(!diff.content_changed());
        assert_eq!(diff.before.title, "Reviewed");
        assert_eq!(diff.after.restored_from, Some(7));
        assert_eq!(diff.after.search_text, "Meet Tuesday");
        assert!(diff.after.attachments.is_empty());
        assert!(diff.after.mail_refs.is_empty());
    })
}

#[test]
fn unlock_does_not_override_live_mail_policy_or_grant_checks() -> Result<(), RecoveryError> {
    let mut page = page()?;
    let (mut section, handle) = session(EDITOR);
    let current = || access(&handle, 1);
    let without_mail = || {
        let mut request = current();
        request.live.readable_mail.clear();
        request
    };
    section.read_version(&page, without_mail(), 2, |v| {
        assert!(v.mail_refs.is_empty())
    })?;
    assert_eq!(
        section.restore_version(&mut page, without_mail(), 7, 2),
        Err(RecoveryError::Forbidden)
    );
    let mut held = current();
    held.live.policy = Policy::LegalHold;
    assert_eq!(
        section.restore_version(&mut page, held, 7, 2),
        Err(RecoveryError::PolicyBlocked(Policy::LegalHold))
    );
    let mut promoted = current();
    promoted.live.grants.insert(READER, Role::Editor);
    assert_eq!(
        section.restore_version(&mut page, promoted, 7, 2),
        Err(RecoveryError::AccessExpansion)
    );
    assert_eq!(section.restore_version(&mut page, current(), 7, 2)?, 8);
    section.read_version(&page, current(), 8, |v| assert_eq!(v.mail_refs, [MAIL]))?;
    section.read_version(&page, without_mail(), 8, |v| {
        assert!(v.mail_refs.is_empty())
    })
}

#[test]
fn restored_head_does_not_reinstate_a_former_reader() -> Result<(), RecoveryError> {
    let mut page = page()?;
    let (mut editor, a) = session(EDITOR);
    let (mut reader, b) = session(SectionGrant {
        actor: READER,
        ..EDITOR
    });
    let reader_access = |seconds| {
        let mut request = access(&b, seconds);
        request.live.actor = READER;
        request.live.protection = Protection::UnlockedFor(READER);
        request.live.grants.insert(READER, Role::Reader);
        request
    };
    reader.read_version(&page, reader_access(1), 2, |v| assert_eq!(v.title, "Draft"))?;
    assert_eq!(
        reader.restore_version(&mut page, reader_access(1), 7, 2),
        Err(RecoveryError::Forbidden)
    );

    // Both stored revisions included the reader. Only the editor remains at restore time.
    assert_eq!(editor.restore_version(&mut page, access(&a, 2), 7, 2)?, 8);
    // Even a stale page grant cannot reveal history through the new head.
    let mut projected = false;
    for number in [2, 7, 8] {
        assert_eq!(
            reader.read_version(&page, reader_access(3), number, |_| projected = true),
            Err(RecoveryError::Unavailable)
        );
    }
    assert!(!projected);
    editor.read_version(&page, access(&a, 3), 8, |v| {
        assert_eq!(v.restored_from, Some(2))
    })
}

#[test]
fn background_diffs_and_failed_restores_do_not_extend_the_unlock() -> Result<(), RecoveryError> {
    let mut page = page()?;
    let (mut section, old) = session(EDITOR);
    section.read_version(&page, access(&old, 4), 2, |v| assert_eq!(v.title, "Draft"))?;
    let mut background = access(&old, 12);
    background.activity = Activity::Background;
    assert!(section.diff_versions(&page, background, 2, 7, |d| d.content_changed())?);
    assert_eq!(
        section.restore_version(&mut page, access(&old, 13), 6, 2),
        Err(RecoveryError::StaleRevision)
    );
    // Only the successful user read at second 4 renewed the ten-second lease.
    assert_eq!(
        section.restore_version(&mut page, access(&old, 14), 7, 2),
        Err(RecoveryError::Unavailable)
    );
    let fresh = section
        .unlock(Duration::from_secs(14), &[1])
        .expect("reopen");
    assert_eq!(
        section.restore_version(&mut page, access(&old, 14), 7, 2),
        Err(RecoveryError::Unavailable)
    );
    assert_eq!(
        section.restore_version(&mut page, access(&fresh, 14), 7, 2)?,
        8
    );
    Ok(())
}

#[test]
fn live_lock_and_grant_replacement_invalidate_restore_handles() -> Result<(), RecoveryError> {
    let mut page = page()?;
    let (mut section, handle) = session(EDITOR);
    let mut locked = access(&handle, 1);
    locked.live.protection = Protection::Locked;
    assert_eq!(
        section.restore_version(&mut page, locked, 7, 2),
        Err(RecoveryError::Unavailable)
    );
    let mut projected = false;
    assert_eq!(
        section.diff_versions(&page, access(&handle, 2), 2, 7, |_| projected = true),
        Err(RecoveryError::Unavailable)
    );
    assert!(!projected);
    let reopened = section
        .unlock(Duration::from_secs(3), &[1])
        .expect("reopen");
    assert_eq!(
        section.restore_version(&mut page, access(&reopened, 3), 7, 2)?,
        8
    );
    let mut replaced = access(&reopened, 4);
    replaced.grant_generation += 1;
    assert_eq!(
        section.restore_version(&mut page, replaced, 8, 7),
        Err(RecoveryError::Unavailable)
    );
    assert!(matches!(
        section.unlock(Duration::from_secs(5), &[1]),
        Err(LockError::Revoked)
    ));
    Ok(())
}
