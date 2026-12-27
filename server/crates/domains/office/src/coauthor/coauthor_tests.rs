use super::*;
use std::time::{Duration, UNIX_EPOCH};

const FIRST: ParagraphId = ParagraphId(10);
const SECOND: ParagraphId = ParagraphId(20);

fn document() -> DocumentId {
    DocumentId {
        account_id: MailboxId::new(13).unwrap(),
        space_id: SpaceId::new(17).unwrap(),
        node_id: NodeId::new(34).unwrap(),
        epoch: Generation(3),
    }
}

fn access(user: i64) -> Access {
    let now = UNIX_EPOCH + Duration::from_secs(1_718_409_600); // 2024-06-15 UTC
    let user_id = ActorId::new(user).unwrap();
    Access {
        active: Owner {
            user_id,
            account_id: document().account_id,
        },
        now,
        grant: Some(Grant {
            user_id,
            document: document(),
            grant_id: 42,
            expires_at: now + Duration::from_secs(60),
        }),
    }
}

fn paragraphs() -> BTreeMap<ParagraphId, String> {
    BTreeMap::from([(FIRST, "first".into()), (SECOND, "second".into())])
}

fn replace(text: &str) -> Change {
    Change::Replace(text.into())
}

#[derive(Clone, Copy)]
struct Author {
    session: Session,
    access: Access,
}

impl Author {
    fn join(room: &mut Room, access: Access) -> Self {
        Self {
            session: room.join(access).unwrap(),
            access,
        }
    }

    fn queue(self, room: &mut Room, paragraph: ParagraphId, change: Change) {
        let base = room
            .read(self.session, self.access, paragraph)
            .unwrap()
            .version;
        room.queue(self.session, self.access, paragraph, base, change)
            .unwrap();
    }

    fn publish_one(self, room: &mut Room) {
        let merge = room.flush(self.session, self.access).unwrap();
        assert_eq!(merge.applied, 1);
        assert!(merge.conflicts.is_empty());
    }

    fn assert_head(self, room: &mut Room, id: ParagraphId, version: u64, text: Option<&str>) {
        let head = room.read(self.session, self.access, id).unwrap();
        assert_eq!((head.version, head.text), (version, text));
    }
}

fn pair() -> (Room, Author, Author) {
    let mut room = Room::new(document(), OfficeFamily::Word, paragraphs()).unwrap();
    let alice = Author::join(&mut room, access(1));
    let bob = Author::join(&mut room, access(2));
    (room, alice, bob)
}

#[test]
fn disjoint_paragraphs_converge_in_either_order() {
    for reverse in [false, true] {
        let (mut room, alice, bob) = pair();
        assert_eq!(
            room.presence(alice.session, alice.access).unwrap(),
            [alice.session.user_id(), bob.session.user_id()]
        );
        alice.queue(&mut room, FIRST, replace("alpha"));
        bob.queue(&mut room, SECOND, replace("beta"));
        bob.assert_head(&mut room, FIRST, 0, Some("first"));
        let order = if reverse { [bob, alice] } else { [alice, bob] };
        for author in order {
            author.publish_one(&mut room);
        }
        for reader in [alice, bob] {
            reader.assert_head(&mut room, FIRST, 1, Some("alpha"));
            reader.assert_head(&mut room, SECOND, 1, Some("beta"));
        }
    }
}

#[test]
fn concurrent_revisions_preserve_both_authors_even_for_equal_text_or_deletion() {
    for (first, second, visible) in [
        (replace("A"), replace("B"), Some("A")),
        (replace("A"), replace("A"), Some("A")),
        (replace("A"), Change::Delete, Some("A")),
        (Change::Delete, replace("B"), None),
    ] {
        let (mut room, alice, bob) = pair();
        alice.queue(&mut room, FIRST, first.clone());
        bob.queue(&mut room, FIRST, second.clone());
        bob.queue(&mut room, SECOND, replace("independent"));
        alice.publish_one(&mut room);
        let merge = room.flush(bob.session, bob.access).unwrap();
        assert_eq!(merge.applied, 1);
        assert_eq!(merge.conflicts.len(), 1);
        let conflict = &merge.conflicts[0];
        for (revision, author, change) in [
            (&conflict.confirmed, alice, first),
            (&conflict.proposed, bob, second),
        ] {
            assert_eq!(revision.author, author.session);
            assert_eq!(revision.paragraph, FIRST);
            assert_eq!(revision.base, 0);
            assert!(revision.change == change);
        }
        bob.assert_head(&mut room, FIRST, 1, visible);
        alice.assert_head(&mut room, SECOND, 1, Some("independent"));
    }
}

#[test]
fn future_bases_are_refused_and_observed_versions_can_advance() {
    let (mut room, alice, bob) = pair();
    assert_eq!(
        room.queue(bob.session, bob.access, FIRST, 1, replace("future")),
        Err(Error::InvalidBase)
    );
    alice.queue(&mut room, FIRST, replace(""));
    alice.publish_one(&mut room);
    bob.assert_head(&mut room, FIRST, 1, Some(""));
    bob.queue(&mut room, FIRST, replace("next"));
    bob.publish_one(&mut room);
    alice.assert_head(&mut room, FIRST, 2, Some("next"));
}

#[test]
fn last_revision_is_readable_and_exhausted_epochs_never_replay() {
    let (mut room, alice, bob) = pair();
    room.heads.insert(
        FIRST,
        Revision {
            author: alice.session,
            paragraph: FIRST,
            base: u64::MAX - 2,
            change: replace("penultimate"),
        },
    );
    alice.queue(&mut room, FIRST, replace("final"));
    alice.publish_one(&mut room);
    bob.assert_head(&mut room, FIRST, u64::MAX, Some("final"));
    assert_eq!(
        room.queue(bob.session, bob.access, FIRST, u64::MAX, Change::Delete),
        Err(Error::Exhausted)
    );

    bob.queue(&mut room, SECOND, replace("pending"));
    room.disconnect(bob.session, bob.access).unwrap();
    room.serial = u64::MAX;
    assert!(matches!(
        room.reconnect(bob.session, bob.access),
        Err(Error::Exhausted)
    ));
    alice.assert_head(&mut room, SECOND, 0, Some("second"));
    let exit = room.safe_exit(bob.session, bob.access).unwrap();
    assert!(matches!(exit.pending.as_slice(), [r] if r.change == replace("pending")));
}

#[test]
fn unsupported_families_and_unqualified_regions_require_sequential_editing() {
    for family in [OfficeFamily::Sheet, OfficeFamily::Presentation] {
        assert_eq!(
            Room::new(document(), family, paragraphs()).err(),
            Some(Error::SequentialRequired)
        );
    }
    assert_eq!(
        Room::new(document(), OfficeFamily::Word, BTreeMap::new()).err(),
        Some(Error::SequentialRequired)
    );
    let (mut room, alice, _) = pair();
    let complex = ParagraphId(99);
    assert_eq!(
        room.queue(alice.session, alice.access, complex, 0, Change::Delete),
        Err(Error::SequentialRequired)
    );
    assert_eq!(
        room.read(alice.session, alice.access, complex).err(),
        Some(Error::SequentialRequired)
    );
    assert!(room
        .safe_exit(alice.session, alice.access)
        .unwrap()
        .pending
        .is_empty());
}

#[test]
fn reconnect_fences_the_old_session_before_replay_and_preserves_origin() {
    let (mut room, alice, bob) = pair();
    alice.queue(&mut room, FIRST, replace("queued"));
    alice.queue(&mut room, SECOND, replace("also queued"));
    let old = alice.session;
    let live = alice.access;
    room.disconnect(old, live).unwrap();
    assert_eq!(
        room.presence(bob.session, bob.access).unwrap(),
        [bob.session.user_id()]
    );
    assert_eq!(room.flush(old, live).err(), Some(Error::Disconnected));
    assert_eq!(room.join(live), Err(Error::AlreadyJoined));
    bob.queue(&mut room, FIRST, replace("online"));
    bob.publish_one(&mut room);
    let (new, merge) = room.reconnect(old, live).unwrap();
    assert_ne!(new, old);
    assert_eq!(merge.applied, 1);
    assert_eq!(merge.conflicts.len(), 1);
    assert_eq!(merge.conflicts[0].proposed.author, old);
    assert!(merge.conflicts[0].proposed.change == replace("queued"));
    assert!(merge.conflicts[0].confirmed.change == replace("online"));
    bob.assert_head(&mut room, SECOND, 1, Some("also queued"));
    assert_eq!(
        room.queue(old, live, SECOND, 1, Change::Delete),
        Err(Error::SessionSuperseded)
    );
    assert_eq!(
        room.reconnect(old, live).err(),
        Some(Error::SessionSuperseded)
    );
    assert_eq!(
        room.safe_exit(
            old,
            Access {
                grant: None,
                ..live
            }
        )
        .err(),
        Some(Error::SessionSuperseded)
    );
    assert_eq!(room.presence(new, live).unwrap().len(), 2);
    let again = room.flush(new, live).unwrap();
    assert_eq!(again.applied, 0);
    assert!(again.conflicts.is_empty());
}

#[test]
fn reconnect_rechecks_each_grant_binding_before_any_publication() {
    let live = access(1);
    let grant = live.grant.unwrap();
    let scope = document();
    for changed in [
        None,
        Some(Grant {
            user_id: access(2).active.user_id,
            ..grant
        }),
        Some(Grant {
            grant_id: 43,
            ..grant
        }),
        Some(Grant {
            expires_at: grant.expires_at + Duration::from_secs(1),
            ..grant
        }),
        Some(Grant {
            document: DocumentId {
                account_id: MailboxId::new(99).unwrap(),
                ..scope
            },
            ..grant
        }),
        Some(Grant {
            document: DocumentId {
                space_id: SpaceId::new(99).unwrap(),
                ..scope
            },
            ..grant
        }),
        Some(Grant {
            document: DocumentId {
                node_id: NodeId::new(99).unwrap(),
                ..scope
            },
            ..grant
        }),
        Some(Grant {
            document: DocumentId {
                epoch: Generation(4),
                ..scope
            },
            ..grant
        }),
    ] {
        let (mut room, alice, bob) = pair();
        alice.queue(&mut room, FIRST, replace("private draft"));
        room.disconnect(alice.session, live).unwrap();
        let denied = Access {
            grant: changed,
            ..live
        };
        assert_eq!(
            room.reconnect(alice.session, denied).err(),
            Some(Error::AccessRevoked)
        );
        assert_eq!(
            room.reconnect(alice.session, live).err(),
            Some(Error::SessionSuperseded)
        );
        bob.assert_head(&mut room, FIRST, 0, Some("first"));
    }
}

#[test]
fn expiry_and_revocation_are_terminal_even_if_old_authority_is_replayed() {
    let live = access(1);
    let expired = Access {
        now: live.grant.unwrap().expires_at,
        ..live
    };
    for denied in [
        expired,
        Access {
            grant: None,
            ..live
        },
    ] {
        let (mut room, alice, bob) = pair();
        assert_eq!(room.join(denied), Err(Error::AccessRevoked));
        alice.queue(&mut room, FIRST, Change::Delete);
        assert_eq!(
            room.flush(alice.session, denied).err(),
            Some(Error::AccessRevoked)
        );
        assert_eq!(
            room.queue(alice.session, live, FIRST, 0, Change::Delete),
            Err(Error::SessionSuperseded)
        );
        bob.assert_head(&mut room, FIRST, 0, Some("first"));
        assert_eq!(
            room.presence(bob.session, bob.access).unwrap(),
            [bob.session.user_id()]
        );
    }
}

#[test]
fn revocation_removes_presence_and_a_delayed_notice_spares_a_new_grant() {
    let (mut room, alice, bob) = pair();
    let revoked = alice.access.grant.unwrap();
    room.revoke(revoked);
    assert_eq!(
        room.presence(bob.session, bob.access).unwrap(),
        [bob.session.user_id()]
    );
    assert_eq!(
        room.queue(alice.session, alice.access, FIRST, 0, Change::Delete),
        Err(Error::SessionSuperseded)
    );
    let fresh = Access {
        grant: Some(Grant {
            grant_id: 99,
            ..revoked
        }),
        ..alice.access
    };
    let new = Author::join(&mut room, fresh);
    room.revoke(revoked);
    new.assert_head(&mut room, FIRST, 0, Some("first"));
}

#[test]
fn foreign_user_or_account_cannot_read_replay_or_evict_the_owner() {
    let (mut room, alice, bob) = pair();
    alice.queue(&mut room, FIRST, replace("private"));
    let mut switched = alice.access;
    switched.active.account_id = MailboxId::new(99).unwrap();
    assert_eq!(room.join(switched), Err(Error::AccessRevoked));
    for foreign in [switched, bob.access] {
        let session = alice.session;
        assert_eq!(
            room.presence(session, foreign).err(),
            Some(Error::AccessRevoked)
        );
        assert_eq!(
            room.read(session, foreign, FIRST).err(),
            Some(Error::AccessRevoked)
        );
        assert_eq!(
            room.queue(session, foreign, FIRST, 0, Change::Delete),
            Err(Error::AccessRevoked)
        );
        assert_eq!(
            room.reconnect(session, foreign).err(),
            Some(Error::AccessRevoked)
        );
        assert_eq!(
            room.safe_exit(session, foreign).err(),
            Some(Error::AccessRevoked)
        );
    }
    bob.assert_head(&mut room, FIRST, 0, Some("first"));
    let exit = room.safe_exit(alice.session, alice.access).unwrap();
    assert_eq!(exit.pending.len(), 1);
    assert!(exit.pending[0].change == replace("private"));
}

#[test]
fn safe_exit_separates_confirmed_pending_and_conflicted_work_by_author() {
    let (mut room, alice, bob) = pair();
    alice.queue(&mut room, FIRST, replace("mine"));
    alice.queue(&mut room, SECOND, replace("confirmed"));
    bob.queue(&mut room, FIRST, replace("theirs"));
    bob.publish_one(&mut room);
    assert_eq!(
        room.flush(alice.session, alice.access)
            .unwrap()
            .conflicts
            .len(),
        1
    );
    alice.queue(&mut room, SECOND, replace("unfinished"));
    bob.queue(&mut room, SECOND, replace("peer draft"));
    let exit = room.safe_exit(alice.session, alice.access).unwrap();
    for (entries, text) in [
        (exit.confirmed, "confirmed"),
        (exit.pending, "unfinished"),
        (exit.conflicted, "mine"),
    ] {
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].author, alice.session);
        assert!(entries[0].change == replace(text));
    }
    bob.assert_head(&mut room, FIRST, 1, Some("theirs"));
    bob.assert_head(&mut room, SECOND, 1, Some("confirmed"));
    assert_eq!(
        room.presence(bob.session, bob.access).unwrap(),
        [bob.session.user_id()]
    );
    assert_eq!(
        room.flush(alice.session, alice.access).err(),
        Some(Error::SessionSuperseded)
    );
    bob.publish_one(&mut room);
}

#[test]
fn clean_exit_keeps_confirmed_text_and_rejoining_never_reuses_the_handle() {
    let (mut room, alice, bob) = pair();
    alice.queue(&mut room, FIRST, replace("confirmed"));
    alice.publish_one(&mut room);
    let exit = room.safe_exit(alice.session, alice.access).unwrap();
    assert_eq!(exit.confirmed.len(), 1);
    assert!(exit.confirmed[0].change == replace("confirmed"));
    assert!(exit.pending.is_empty() && exit.conflicted.is_empty());
    bob.assert_head(&mut room, FIRST, 1, Some("confirmed"));
    let fresh = Author::join(&mut room, alice.access);
    assert_ne!(fresh.session, alice.session);
    assert_eq!(
        room.safe_exit(alice.session, alice.access).err(),
        Some(Error::SessionSuperseded)
    );
    let empty = room.safe_exit(fresh.session, fresh.access).unwrap();
    assert!(empty.confirmed.is_empty() && empty.pending.is_empty() && empty.conflicted.is_empty());
}
