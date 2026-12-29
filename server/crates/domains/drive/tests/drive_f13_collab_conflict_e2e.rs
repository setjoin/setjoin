//! F13 (#1120) in-memory editor sessions on one Drive main ref.

use setjoin_contracts::ids::{ActorId, NodeId, SpaceId, VersionId};
use setjoin_drive::collab_save_conflict::{
    App, CollabFile, ConflictCopy, ConflictReason, Edit, EditGrant, Error, File, NextStep,
    SaveOutcome, Version,
};
use std::num::{NonZeroU128, NonZeroU64};

fn id(value: i64) -> VersionId {
    VersionId::new(value).unwrap()
}

fn version(value: i64, revision: u64, parent: i64) -> Version {
    Version {
        id: id(value),
        revision: NonZeroU64::new(revision).unwrap(),
        parent: Some(id(parent)),
    }
}

fn editor(actor: i64, session: u128) -> EditGrant {
    EditGrant {
        file: File {
            space: SpaceId::new(11).unwrap(),
            node: NodeId::new(12).unwrap(),
        },
        actor: ActorId::new(actor).unwrap(),
        session: NonZeroU128::new(session).unwrap(),
        grant_epoch: 3,
    }
}

fn advance(file: &mut CollabFile, edit: Edit, grant: EditGrant, next: Version, now: u64) -> Edit {
    let outcome = file.save(edit, Some(grant), next.id, now).unwrap();
    let SaveOutcome::Advanced(updated) = outcome else {
        panic!("expected an advance, got {outcome:?}");
    };
    assert_eq!(file.head(), next);
    assert_eq!(updated.base(), next);
    assert_eq!(updated.lock_epoch(), edit.lock_epoch());
    updated
}

#[test]
fn pending_draft_tracks_expiry_replacement_and_then_a_divergent_head() {
    let first = editor(1, 101);
    let second = editor(2, 202);
    let source = version(30, 4, 25);
    let mut file = CollabFile::new(first.file, App::WordSet, source, 7);
    let old = file
        .open(Some(first), App::WordSet, id(30), 4, 0, 10)
        .unwrap();
    assert_eq!(old.lock_epoch(), 8);
    assert_eq!(file.renew(old, Some(first), 5, 15), Ok(20));
    assert_eq!(file.renew(old, Some(first), 6, 1), Ok(20));
    assert_eq!(
        file.open(Some(second), App::WordSet, id(30), 4, 19, 10),
        Err(Error::LockHeld {
            expires_at_secs: 20
        })
    );

    let expired = ConflictCopy {
        file: first.file,
        app: App::WordSet,
        actor: first.actor,
        session: first.session,
        draft_id: id(31),
        source,
        current_head: source,
        reason: ConflictReason::LockExpired,
        next_step: NextStep::ReopenAndSaveAs,
    };
    assert_eq!(file.renew(old, Some(first), 20, 10), Err(Error::LockLost));
    assert_eq!(
        file.save(old, Some(first), id(31), 20),
        Ok(SaveOutcome::ConflictCopy(expired))
    );
    assert_eq!(file.head(), source);

    let winner = file
        .open(Some(second), App::WordSet, id(30), 4, 20, 10)
        .unwrap();
    assert_eq!(winner.lock_epoch(), 9);
    assert_eq!(
        file.save(old, Some(first), id(31), 20),
        Ok(SaveOutcome::ConflictCopy(ConflictCopy {
            reason: ConflictReason::LockReplaced,
            ..expired
        }))
    );
    assert_eq!(file.head(), source);
    let winner = advance(&mut file, winner, second, version(40, 5, 30), 21);
    let head = version(50, 6, 40);
    let winner = advance(&mut file, winner, second, head, 22);

    // Retrying the same draft must still fork from 30, even two saves later.
    let divergent = ConflictCopy {
        current_head: head,
        reason: ConflictReason::StaleBase,
        next_step: NextStep::CompareAndKeepBoth,
        ..expired
    };
    for now in [23, 24] {
        assert_eq!(
            file.save(old, Some(first), id(31), now),
            Ok(SaveOutcome::ConflictCopy(divergent))
        );
        assert_eq!(file.head(), head);
    }
    assert_eq!(file.renew(winner, Some(second), 25, 10), Ok(35));
    advance(&mut file, winner, second, version(60, 7, 50), 34);
}

#[test]
fn reconstruction_fences_the_same_session_even_with_an_identical_base() {
    let grant = editor(1, 101);
    let live = Some(grant);
    let mut file = CollabFile::new(grant.file, App::GridSet, version(30, 4, 25), 7);
    let edit = file.open(live, App::GridSet, id(30), 4, 0, 10).unwrap();
    let head = version(40, 5, 30);
    let saved = advance(&mut file, edit, grant, head, 1);

    let mut restored = CollabFile::new(grant.file, App::GridSet, file.head(), saved.lock_epoch());
    let current = restored.open(live, App::GridSet, id(40), 5, 2, 10).unwrap();
    assert_eq!(current.lock_epoch(), saved.lock_epoch() + 1);
    assert_eq!(restored.renew(saved, live, 3, 60), Err(Error::LockLost));
    assert_eq!(
        restored.save(saved, live, id(41), 3),
        Ok(SaveOutcome::ConflictCopy(ConflictCopy {
            file: grant.file,
            app: App::GridSet,
            actor: grant.actor,
            session: grant.session,
            draft_id: id(41),
            source: head,
            current_head: head,
            reason: ConflictReason::LockReplaced,
            next_step: NextStep::ReopenAndSaveAs,
        }))
    );
    assert_eq!(restored.head(), head);
    assert_eq!(restored.renew(current, live, 4, 1), Ok(12));
    advance(&mut restored, current, grant, version(42, 6, 40), 5);
}

#[test]
fn revoked_or_changed_grants_cannot_save_or_read_conflict_history() {
    let grant = editor(1, 101);
    let live = Some(grant);
    let mut file = CollabFile::new(grant.file, App::SlideSet, version(30, 4, 25), 0);
    let old = file.open(live, App::SlideSet, id(30), 4, 0, 10).unwrap();
    let head = version(40, 5, 30);
    let current = advance(&mut file, old, grant, head, 1);
    assert_eq!(file.renew(old, live, 1, 60), Err(Error::StaleVersion));
    let regranted = EditGrant {
        grant_epoch: grant.grant_epoch + 1,
        ..grant
    };
    let mut other_space = grant;
    other_space.file.space = SpaceId::new(99).unwrap();
    for denied in [
        None,
        Some(editor(1, 202)),
        Some(editor(2, 101)),
        Some(other_space),
        Some(regranted),
    ] {
        assert_eq!(file.renew(old, denied, 2, 60), Err(Error::AccessDenied));
        assert_eq!(file.save(old, denied, id(41), 2), Err(Error::AccessDenied));
        assert_eq!(
            file.save(current, denied, id(42), 2),
            Err(Error::AccessDenied)
        );
        assert_eq!(file.head(), head);
    }
    assert_eq!(
        file.open(Some(regranted), App::SlideSet, id(40), 5, 9, 10),
        Err(Error::LockHeld {
            expires_at_secs: 10
        })
    );
    let fresh = file
        .open(Some(regranted), App::SlideSet, id(40), 5, 10, 10)
        .unwrap();
    advance(&mut file, fresh, regranted, version(43, 6, 40), 11);
}

#[test]
fn committed_draft_cannot_be_replayed_after_two_more_saves() -> Result<(), Error> {
    let grant = editor(1, 101);
    let live = Some(grant);
    let mut file = CollabFile::new(grant.file, App::PdfSet, version(30, 4, 25), 7);
    let first = file.open(live, App::PdfSet, id(30), 4, 0, 10)?;
    let current = advance(&mut file, first, grant, version(40, 5, 30), 1);
    let current = advance(&mut file, current, grant, version(50, 6, 40), 2);
    let head = version(60, 7, 50);
    let current = advance(&mut file, current, grant, head, 3);

    for edit in [first, current] {
        assert_eq!(file.save(edit, live, id(40), 4), Err(Error::ReusedVersion));
        assert_eq!(file.head(), head);
    }
    advance(&mut file, current, grant, version(45, 8, 60), 5);
    Ok(())
}

#[test]
fn rejected_opens_and_reused_draft_ids_preserve_lock_and_lineage() {
    let grant = editor(1, 101);
    let live = Some(grant);
    let source = version(30, 4, 25);
    let mut file = CollabFile::new(grant.file, App::PdfSet, source, 7);
    assert_eq!(
        file.open(live, App::WordSet, id(30), 4, 0, 10),
        Err(Error::WrongApp)
    );
    for (expected, revision) in [(id(25), 4), (id(30), 3)] {
        assert_eq!(
            file.open(live, App::PdfSet, expected, revision, 0, 10),
            Err(Error::StaleVersion)
        );
    }
    let old = file.open(live, App::PdfSet, id(30), 4, 0, 10).unwrap();
    assert_eq!(old.lock_epoch(), 8);
    let current = advance(&mut file, old, grant, version(40, 5, 30), 1);
    let head = version(50, 6, 40);
    let current = advance(&mut file, current, grant, head, 2);
    for reused in [25, 30, 40, 50] {
        assert_eq!(
            file.save(old, live, id(reused), 3),
            Err(Error::ReusedVersion)
        );
        assert_eq!(file.head(), head);
    }
    advance(&mut file, current, grant, version(60, 7, 50), 4);
}
