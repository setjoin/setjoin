//! P06 (#1129) exercises the public co-edit session and in-memory DOCX bytes.

mod support;

use std::time::{Duration, UNIX_EPOCH};

use setjoin_contracts::ids::{ActorId, Generation, MailboxId, NodeId, SpaceId};
use setjoin_office::docx_coedit_session::{
    Access, Change, DocumentId, DocxCoeditSession, ElementFamily, Error, Exit, Grant, Owner,
    ParagraphId, Revision, Session,
};
use setjoin_office_docx::Document;

const TITLE: ParagraphId = ParagraphId(11);
const BODY: ParagraphId = ParagraphId(22);

fn document() -> DocumentId {
    DocumentId {
        account_id: MailboxId::new(1).unwrap(),
        space_id: SpaceId::new(2).unwrap(),
        node_id: NodeId::new(3).unwrap(),
        epoch: Generation(4),
    }
}

fn access(actor: i64, grant_id: u64) -> Access {
    let user_id = ActorId::new(actor).unwrap();
    Access {
        active: Owner {
            user_id,
            account_id: document().account_id,
        },
        grant: Some(Grant {
            user_id,
            document: document(),
            grant_id,
            expires_at: UNIX_EPOCH + Duration::from_secs(60),
        }),
        now: UNIX_EPOCH,
    }
}

fn open() -> (Document, DocxCoeditSession) {
    let doc = Document::open(&support::package(support::BODY, None)).unwrap();
    let [title, body] = doc.paragraphs().unwrap() else {
        panic!("expected two editable paragraphs")
    };
    let regions = [
        (TITLE, (ElementFamily::Paragraph, title.text())),
        (BODY, (ElementFamily::Paragraph, body.text())),
    ];
    let room = DocxCoeditSession::new(document(), regions.into()).unwrap();
    (doc, room)
}

fn replace(text: &str) -> Change {
    Change::Replace(text.into())
}

fn publish(
    room: &mut DocxCoeditSession,
    author: Session,
    live: Access,
    paragraph: ParagraphId,
    change: Change,
) {
    let base = room.read(author, live, paragraph).unwrap().base;
    room.queue(base, live, change).unwrap();
    let merge = room.flush(author, live).unwrap();
    assert_eq!(merge.applied, 1);
    assert!(merge.conflicts.is_empty());
}

fn assert_only_edit(
    edits: &[Revision],
    author: Session,
    paragraph: ParagraphId,
    base: u64,
    change: Change,
) {
    let [edit] = edits else {
        panic!("expected one edit, got {}", edits.len())
    };
    assert_eq!(
        (edit.author, edit.paragraph, edit.base),
        (author, paragraph, base)
    );
    assert!(edit.change == change);
}

#[test]
fn three_authors_recover_a_stale_deletion_and_export_only_confirmed_heads() {
    let (mut doc, mut room) = open();
    let (a, b, c) = (access(10, 1), access(20, 2), access(30, 3));
    let alice = room.join(a).unwrap();
    let bob = room.join(b).unwrap();
    let carol = room.join(c).unwrap();
    let title = room.read(alice, a, TITLE).unwrap().base;
    let body = room.read(alice, a, BODY).unwrap().base;
    room.queue(title, a, Change::Delete).unwrap();
    room.queue(body, a, replace("Shared body")).unwrap();
    room.disconnect(alice, a).unwrap();
    assert_eq!(
        room.presence(carol, c).unwrap(),
        [bob.user_id(), carol.user_id()]
    );
    assert!(matches!(room.flush(alice, a), Err(Error::Disconnected)));

    publish(&mut room, bob, b, TITLE, replace("First title"));
    publish(&mut room, carol, c, TITLE, replace("Final title"));
    let Exit::Clean { confirmed } = room.safe_exit(bob, b).unwrap() else {
        panic!("Bob's edit was confirmed before Carol revised it")
    };
    assert_only_edit(&confirmed, bob, TITLE, 0, replace("First title"));

    let (resumed, replay) = room
        .reconnect(alice, |scope| {
            assert_eq!(scope, document());
            a
        })
        .unwrap();
    assert_ne!(resumed, alice);
    assert_eq!(replay.applied, 1);
    let [conflict] = replay.conflicts.as_slice() else {
        panic!("only the title should conflict")
    };
    assert_eq!(conflict.confirmed.author, carol);
    assert_eq!(conflict.confirmed.paragraph, TITLE);
    assert_eq!(conflict.confirmed.base, 1);
    assert!(conflict.confirmed.change == replace("Final title"));
    assert_eq!(
        room.queue(body, a, Change::Delete),
        Err(Error::SessionSuperseded)
    );

    let draft = room.read(resumed, a, BODY).unwrap().base;
    room.queue(draft, a, replace("Private draft")).unwrap();
    assert!(matches!(
        room.safe_exit(resumed, c),
        Err(Error::AccessRevoked)
    ));
    let Exit::RecoveryRequired(journal) = room.safe_exit(resumed, a).unwrap() else {
        panic!("Alice needs both her draft and her conflicting deletion")
    };
    assert_only_edit(&journal.confirmed, alice, BODY, 0, replace("Shared body"));
    assert_only_edit(&journal.pending, resumed, BODY, 1, replace("Private draft"));
    assert_only_edit(&journal.conflicted, alice, TITLE, 0, Change::Delete);
    assert!(journal.conflicted[0] == conflict.proposed);
    assert_eq!(room.presence(carol, c).unwrap(), [carol.user_id()]);

    // The remaining author exports the current heads after both peers leave.
    for (index, paragraph, version) in [(0, TITLE, 2), (1, BODY, 1)] {
        let head = room.read(carol, c, paragraph).unwrap();
        assert_eq!(head.base.version(), version);
        doc.set_paragraph_text(index, head.text.unwrap()).unwrap();
    }
    let reopened = Document::open(&doc.save().unwrap()).unwrap();
    let paragraphs = reopened.paragraphs().unwrap();
    assert_eq!(paragraphs.len(), 2);
    assert_eq!(paragraphs[0].text(), "Final title");
    assert_eq!(paragraphs[1].text(), "Shared body");
    let Exit::Clean { confirmed } = room.safe_exit(carol, c).unwrap() else {
        panic!("Carol has no unconfirmed work")
    };
    assert_only_edit(&confirmed, carol, TITLE, 1, replace("Final title"));
}

#[test]
fn revocation_preserves_a_confirmed_deletion_and_drops_the_queued_restore() {
    let (_, mut room) = open();
    let (a, b) = (access(10, 1), access(20, 2));
    let writer = room.join(a).unwrap();
    let peer = room.join(b).unwrap();
    publish(&mut room, writer, a, BODY, Change::Delete);
    let deleted = room.read(writer, a, BODY).unwrap().base;
    room.queue(deleted, a, replace("Unpublished restore"))
        .unwrap();
    room.revoke(a.grant.unwrap());
    assert_eq!(room.presence(peer, b).unwrap(), [peer.user_id()]);
    assert!(matches!(
        room.flush(writer, a),
        Err(Error::SessionSuperseded)
    ));
    assert!(matches!(
        room.safe_exit(writer, a),
        Err(Error::SessionSuperseded)
    ));

    let renewed = access(10, 3);
    let next = room.join(renewed).unwrap();
    assert_ne!(next, writer);
    room.revoke(a.grant.unwrap());
    assert!(matches!(
        room.reconnect(writer, |_| renewed),
        Err(Error::SessionSuperseded)
    ));
    assert_eq!(
        room.queue(deleted, renewed, replace("Late restore")),
        Err(Error::SessionSuperseded)
    );
    let empty = room.flush(next, renewed).unwrap();
    assert_eq!(empty.applied, 0);
    assert!(empty.conflicts.is_empty());
    let head = room.read(peer, b, BODY).unwrap();
    assert_eq!((head.base.version(), head.text), (1, None));

    publish(&mut room, next, renewed, BODY, replace(""));
    let head = room.read(peer, b, BODY).unwrap();
    assert_eq!((head.base.version(), head.text), (2, Some("")));
    let Exit::Clean { confirmed } = room.safe_exit(next, renewed).unwrap() else {
        panic!("the new grant must start with an empty journal")
    };
    assert_only_edit(&confirmed, next, BODY, 1, replace(""));
}

#[test]
fn disconnected_exit_rechecks_live_authority_before_releasing_private_work() {
    let a = access(10, 1);
    let mut b = access(20, 2);
    b.grant.as_mut().unwrap().expires_at += Duration::from_secs(60);
    let expiry = a.grant.unwrap().expires_at;
    let valid = Access {
        now: expiry - Duration::from_secs(1),
        ..a
    };
    for (live, can_recover) in [
        (valid, true),
        (Access { now: expiry, ..a }, false),
        (Access { grant: None, ..a }, false),
        (access(10, 3), false),
    ] {
        let (_, mut room) = open();
        let writer = room.join(a).unwrap();
        let peer = room.join(b).unwrap();
        let base = room.read(writer, a, TITLE).unwrap().base;
        room.queue(base, a, replace("Private title")).unwrap();
        room.disconnect(writer, a).unwrap();
        let result = room.safe_exit(writer, live);
        if can_recover {
            let Exit::RecoveryRequired(journal) = result.unwrap() else {
                panic!("the disconnected author still has a draft")
            };
            assert_only_edit(&journal.pending, writer, TITLE, 0, replace("Private title"));
            assert!(journal.confirmed.is_empty());
            assert!(journal.conflicted.is_empty());
        } else {
            assert!(matches!(result, Err(Error::AccessRevoked)));
        }
        // Replaying the original access snapshot cannot retrieve or publish the draft.
        assert!(matches!(
            room.safe_exit(writer, a),
            Err(Error::SessionSuperseded)
        ));
        assert!(matches!(
            room.reconnect(writer, |_| a),
            Err(Error::SessionSuperseded)
        ));
        let observer = Access { now: live.now, ..b };
        let head = room.read(peer, observer, TITLE).unwrap();
        assert_eq!((head.base.version(), head.text), (0, Some("original")));
    }
}
