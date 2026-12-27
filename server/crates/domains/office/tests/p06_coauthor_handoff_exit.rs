//! P06 exit journals, provider close checks and offline comparison.
//! Desktop admission and OfflineCopy require a reducer-issued Launch. Keep
//! that boundary intact and exercise the in-memory contracts available here.
#![forbid(unsafe_code)]

mod support;

use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, NodeId, SpaceId, VersionId};
use setjoin_office::{
    coauthor::{Access, Change, DocumentId, Error, Grant, ParagraphId, Room},
    desktop_handoff::OfficeFamily,
    external_editor as editor,
    offline::Owner,
};
use setjoin_office_docx::Document;
use setjoin_spreadsheet::{collab, CellAddr, CellValue, Workbook};
use sha2::{Digest as _, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TITLE: ParagraphId = ParagraphId(11);
const BODY: ParagraphId = ParagraphId(22);
fn end() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(60)
}

fn document() -> DocumentId {
    DocumentId {
        account_id: MailboxId::new(1).unwrap(),
        space_id: SpaceId::new(2).unwrap(),
        node_id: NodeId::new(3).unwrap(),
        epoch: Generation(4),
    }
}

fn access(id: i64) -> Access {
    let user_id = ActorId::new(id).unwrap();
    Access {
        active: Owner {
            user_id,
            account_id: document().account_id,
        },
        now: UNIX_EPOCH,
        grant: Some(Grant {
            user_id,
            document: document(),
            grant_id: 7,
            expires_at: end(),
        }),
    }
}

fn room() -> Room {
    Room::new(
        document(),
        OfficeFamily::Word,
        [(TITLE, "original".into()), (BODY, "untouched".into())].into(),
    )
    .unwrap()
}

fn replace(text: &str) -> Change {
    Change::Replace(text.into())
}

#[test]
fn disconnected_exit_returns_only_unpublished_work_and_releases_the_slot() {
    let mut room = room();
    let (a, b) = (access(10), access(20));
    let writer = room.join(a).unwrap();
    let peer = room.join(b).unwrap();
    assert_eq!(room.join(a), Err(Error::AlreadyJoined));
    assert_eq!(
        room.presence(peer, b).unwrap(),
        [writer.user_id(), peer.user_id()]
    );
    room.queue(writer, a, TITLE, 0, replace("private")).unwrap();
    room.disconnect(writer, a).unwrap();
    assert_eq!(room.presence(peer, b).unwrap(), [peer.user_id()]);
    assert!(matches!(room.flush(writer, a), Err(Error::Disconnected)));
    assert!(matches!(
        room.safe_exit(writer, b),
        Err(Error::AccessRevoked)
    ));

    let exit = room.safe_exit(writer, a).unwrap();
    assert!(exit.confirmed.is_empty() && exit.conflicted.is_empty());
    let [edit] = exit.pending.as_slice() else {
        panic!("expected one recovery edit")
    };
    assert_eq!((edit.author, edit.paragraph, edit.base), (writer, TITLE, 0));
    assert!(edit.change == replace("private"));
    let next = room.join(a).unwrap();
    assert_ne!(next, writer);
    assert!(matches!(
        room.reconnect(writer, a),
        Err(Error::SessionSuperseded)
    ));
    assert_eq!(room.flush(next, a).unwrap().applied, 0);
    let head = room.read(peer, b, TITLE).unwrap();
    assert_eq!((head.version, head.text), (0, Some("original")));
}

#[test]
fn reconnect_preserves_edit_origin_and_exit_separates_all_three_states() {
    let mut room = room();
    let (a, b) = (access(10), access(20));
    let old = room.join(a).unwrap();
    let peer = room.join(b).unwrap();
    room.queue(old, a, TITLE, 0, Change::Delete).unwrap();
    room.queue(old, a, BODY, 0, replace("independent")).unwrap();
    room.disconnect(old, a).unwrap();
    room.queue(peer, b, TITLE, 0, replace("peer title"))
        .unwrap();
    assert_eq!(room.flush(peer, b).unwrap().applied, 1);

    let (current, merge) = room.reconnect(old, a).unwrap();
    assert_ne!(old, current);
    assert_eq!(merge.applied, 1);
    let [conflict] = merge.conflicts.as_slice() else {
        panic!("expected just the stale deletion")
    };
    assert_eq!(conflict.confirmed.author, peer);
    assert!(conflict.confirmed.change == replace("peer title"));
    assert_eq!(conflict.proposed.author, old);
    assert_eq!(conflict.proposed.paragraph, TITLE);
    assert!(conflict.proposed.change == Change::Delete);
    assert!(matches!(
        room.safe_exit(old, a),
        Err(Error::SessionSuperseded)
    ));
    let retry = room.flush(current, a).unwrap();
    assert_eq!(retry.applied, 0);
    assert!(retry.conflicts.is_empty());
    room.queue(current, a, BODY, 1, replace("draft")).unwrap();

    let exit = room.safe_exit(current, a).unwrap();
    assert!(exit.conflicted == [conflict.proposed.clone()]);
    assert!(
        matches!(exit.confirmed.as_slice(),[r] if r.author == old && r.paragraph == BODY && r.change == replace("independent"))
    );
    assert!(
        matches!(exit.pending.as_slice(),[r] if r.author == current && r.base == 1 && r.change == replace("draft"))
    );
    assert_eq!(room.read(peer, b, TITLE).unwrap().text, Some("peer title"));
    let head = room.read(peer, b, BODY).unwrap();
    assert_eq!((head.version, head.text), (1, Some("independent")));
}

#[test]
fn expiry_or_loss_of_grant_on_resume_discards_the_queue_before_publication() {
    let a = access(10);
    for lost in [Access { now: end(), ..a }, Access { grant: None, ..a }] {
        let mut room = room();
        let old = room.join(a).unwrap();
        room.queue(old, a, TITLE, 0, Change::Delete).unwrap();
        room.disconnect(old, a).unwrap();
        assert!(matches!(
            room.reconnect(old, lost),
            Err(Error::AccessRevoked)
        ));
        assert!(matches!(
            room.reconnect(old, a),
            Err(Error::SessionSuperseded)
        ));
        let grant = a.grant.unwrap();
        let renewed = Access {
            now: end(),
            grant: Some(Grant {
                grant_id: 8,
                expires_at: end() + Duration::from_secs(60),
                ..grant
            }),
            ..a
        };
        let new = room.join(renewed).unwrap();
        room.revoke(grant);
        assert_eq!(
            room.read(new, renewed, TITLE).unwrap().text,
            Some("original")
        );
        assert_eq!(room.flush(new, renewed).unwrap().applied, 0);
    }
}

#[test]
fn graceful_close_flushes_before_exporting_the_confirmed_docx() {
    use editor::{Access::*, Disposition::*};
    let provider = editor::ProviderState {
        admin_enabled: true,
        qualified_until: Some(end()),
        healthy: false,
    };
    let a = access(10);
    let mut room = room();
    let writer = room.join(a).unwrap();
    room.queue(writer, a, TITLE, 0, replace("published"))
        .unwrap();
    assert_eq!(provider.active_session(a.now, Write), FlushAndClose);
    assert_eq!(provider.active_session(a.now, ReadOnly), ForceReadOnly);
    assert_eq!(provider.active_session(a.now, Revoked), Evict);
    let merge = room.flush(writer, a).unwrap();
    assert_eq!(merge.applied, 1);
    assert!(merge.conflicts.is_empty());
    let exit = room.safe_exit(writer, a).unwrap();
    assert!(exit.pending.is_empty() && exit.conflicted.is_empty());
    let [edit] = exit.confirmed.as_slice() else {
        panic!("expected one confirmed revision")
    };
    assert_eq!(edit.paragraph, TITLE);
    let Change::Replace(text) = &edit.change else {
        panic!("expected replacement")
    };
    let source = support::package(support::BODY, None);
    let mut doc = Document::open(&source).unwrap();
    doc.set_paragraph_text(0, text).unwrap();
    let reopened = Document::open(&doc.save().unwrap()).unwrap();
    let paragraphs = reopened.paragraphs().unwrap();
    assert_eq!(paragraphs[0].text(), "published");
    assert_eq!(paragraphs[1].text(), "untouched");
}

#[test]
fn save_and_close_both_recheck_the_lock_and_drive_head() {
    use editor::{Action, Binding, Callback, Observation, Refusal};
    let lock = b"review-lock";
    let pin = Binding {
        provider: "review",
        generation: Generation(1),
        actor: access(10).active.user_id,
        space: document().space_id,
        node: document().node_id,
        version: VersionId::new(5).unwrap(),
        lock_id: [1; 16],
        lock_sha256: Digest(Sha256::digest(lock).into()),
        lock_expires_at: end(),
        save_as_allowed: false,
        max_bytes: editor::MAX_FILE_BYTES,
    };
    let size = support::package(support::BODY, None).len() as u64;
    for action in [Action::Save, Action::Close] {
        let mut seen = Observation {
            at: end() - Duration::from_secs(1),
            head: pin.version,
            measured_size: size,
            callback: Callback {
                action,
                binding: pin,
                lock,
                size,
            },
        };
        assert_eq!(pin.verify_callback(&seen), Ok(()));
        seen.callback.lock = b"different";
        assert_eq!(pin.verify_callback(&seen), Err(Refusal::LockDigestMismatch));
        seen.callback.lock = lock;
        seen.callback.binding.lock_id = [2; 16];
        assert_eq!(pin.verify_callback(&seen), Err(Refusal::LockMismatch));
        seen.callback.binding = pin;
        seen.head = VersionId::new(6).unwrap();
        assert_eq!(pin.verify_callback(&seen), Err(Refusal::StaleVersion));
        seen.head = pin.version;
        seen.at = end();
        assert_eq!(pin.verify_callback(&seen), Err(Refusal::ExpiredLock));
    }
}

#[test]
fn offline_sheet_conflict_keeps_both_packages_and_rejects_a_moved_base() {
    assert!(matches!(
        Room::new(
            document(),
            OfficeFamily::Sheet,
            [(TITLE, "A1".into())].into()
        ),
        Err(Error::SequentialRequired)
    ));
    let base = Workbook::with_sheet_name("Budget")
        .unwrap()
        .to_bytes()
        .unwrap();
    let cell = CellAddr::from_a1("A1").unwrap();
    let edit = |value| {
        let mut book = Workbook::from_bytes(&base).unwrap();
        book.set_cell_value(0, cell, CellValue::Number(value))
            .unwrap();
        book.to_bytes().unwrap()
    };
    let (local, remote) = (edit(10.0), edit(20.0));
    let left = collab::Revision::new("Alice", &base, &local).unwrap();
    let right = collab::Revision::new("Bob", &base, &remote).unwrap();
    assert!(matches!(
        collab::compare(&remote, &left, &right),
        Err(setjoin_spreadsheet::Error::Invalid(_))
    ));
    let result = collab::compare(&base, &left, &right).unwrap();
    assert_eq!(result.classification(), collab::Classification::Conflict);
    assert_eq!(result.conflicts().len(), 1);
    assert_eq!(result.conflicts()[0].left.target.start, cell);
    assert!(result.versions()[0].verify_original(&local));
    assert!(result.versions()[1].verify_original(&remote));
}
