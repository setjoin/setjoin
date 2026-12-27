//! P06 Stage A. One in-memory DOCX session per unique document epoch.
//! The trusted host classifies regions and supplies live access for each call.
//! Nothing here persists a Drive version or authorizes a subsequent save.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use setjoin_contracts::ids::ActorId;

pub use crate::coauthor::{
    Access, Change, DocumentId, Error, Exit as Journal, Grant, Merge, Owner, ParagraphId, Revision,
    Session,
};
use crate::coauthor::{OfficeFamily, Room};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElementFamily {
    Paragraph,
    Table,
    Drawing,
    Field,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditMode {
    Coedit,
    Sequential,
}

impl ElementFamily {
    pub fn mode(self) -> EditMode {
        match self {
            Self::Paragraph => EditMode::Coedit,
            _ => EditMode::Sequential,
        }
    }
}

/// An observed revision, bound to the document and connection that read it.
/// A delayed submission cannot substitute the caller's new session or a newer base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EditBase {
    session: Session,
    paragraph: ParagraphId,
    version: u64,
}

impl EditBase {
    pub fn version(self) -> u64 {
        self.version
    }
}

pub struct ParagraphView<'a> {
    pub base: EditBase,
    /// A deletion is distinct from an empty paragraph.
    pub text: Option<&'a str>,
}

/// Only the exiting author's work. Even a clean exit confirms in-memory edits only.
#[must_use]
pub enum Exit {
    Clean { confirmed: Vec<Revision> },
    RecoveryRequired(Journal),
}

pub struct DocxCoeditSession {
    document: DocumentId,
    room: Room,
}

impl DocxCoeditSession {
    /// Classifications come from the host's document inventory, never an edit.
    /// Keep complex regions out of the room even in a mixed document.
    pub fn new(
        document: DocumentId,
        regions: BTreeMap<ParagraphId, (ElementFamily, String)>,
    ) -> Result<Self, Error> {
        let paragraphs = regions
            .into_iter()
            .filter_map(|(id, (family, text))| {
                (family.mode() == EditMode::Coedit).then_some((id, text))
            })
            .collect();
        Ok(Self {
            document,
            room: Room::new(document, OfficeFamily::Word, paragraphs)?,
        })
    }

    pub fn join(&mut self, access: Access) -> Result<Session, Error> {
        self.room.join(access)
    }

    pub fn presence(&mut self, session: Session, access: Access) -> Result<Vec<ActorId>, Error> {
        self.room.presence(session, access)
    }

    pub fn read(
        &mut self,
        session: Session,
        access: Access,
        paragraph: ParagraphId,
    ) -> Result<ParagraphView<'_>, Error> {
        let head = self.room.read(session, access, paragraph)?;
        Ok(ParagraphView {
            base: EditBase {
                session,
                paragraph,
                version: head.version,
            },
            text: head.text,
        })
    }

    pub fn queue(&mut self, base: EditBase, access: Access, change: Change) -> Result<(), Error> {
        self.room
            .queue(base.session, access, base.paragraph, base.version, change)
    }

    /// Independent paragraphs advance even when another proposal conflicts.
    /// Each conflict returns both the confirmed revision and the proposed change.
    pub fn flush(&mut self, session: Session, access: Access) -> Result<Merge, Error> {
        self.room.flush(session, access)
    }

    pub fn disconnect(&mut self, session: Session, access: Access) -> Result<(), Error> {
        self.room.disconnect(session, access)
    }

    /// Resolve the authenticated caller, current time and live grant again.
    /// Return an absent grant on denial or uncertainty. The room checks the old
    /// session epoch and exact grant, then rotates the epoch before replay.
    pub fn reconnect(
        &mut self,
        previous: Session,
        reauthorize: impl FnOnce(DocumentId) -> Access,
    ) -> Result<(Session, Merge), Error> {
        let fresh = reauthorize(self.document);
        self.room.reconnect(previous, fresh)
    }

    pub fn revoke(&mut self, grant: Grant) {
        self.room.revoke(grant);
    }

    /// Release presence without publishing pending changes, even while disconnected.
    pub fn safe_exit(&mut self, session: Session, access: Access) -> Result<Exit, Error> {
        let journal = self.room.safe_exit(session, access)?;
        if journal.pending.is_empty() && journal.conflicted.is_empty() {
            Ok(Exit::Clean {
                confirmed: journal.confirmed,
            })
        } else {
            Ok(Exit::RecoveryRequired(journal))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{Generation, MailboxId, NodeId, SpaceId};
    use std::time::{Duration, UNIX_EPOCH};

    const TITLE: ParagraphId = ParagraphId(1);
    const BODY: ParagraphId = ParagraphId(2);

    fn document() -> DocumentId {
        DocumentId {
            account_id: MailboxId::new(10).unwrap(),
            space_id: SpaceId::new(20).unwrap(),
            node_id: NodeId::new(30).unwrap(),
            epoch: Generation(4),
        }
    }

    fn access(document: DocumentId, actor: i64) -> Access {
        let user_id = ActorId::new(actor).unwrap();
        Access {
            active: Owner {
                account_id: document.account_id,
                user_id,
            },
            grant: Some(Grant {
                user_id,
                document,
                grant_id: 7,
                expires_at: UNIX_EPOCH + Duration::from_secs(60),
            }),
            now: UNIX_EPOCH,
        }
    }

    fn open(document: DocumentId) -> DocxCoeditSession {
        DocxCoeditSession::new(
            document,
            BTreeMap::from([
                (TITLE, (ElementFamily::Paragraph, "title".into())),
                (BODY, (ElementFamily::Paragraph, "body".into())),
            ]),
        )
        .unwrap()
    }

    fn replace(text: &str) -> Change {
        Change::Replace(text.into())
    }

    #[test]
    fn only_qualified_paragraphs_are_addressable_in_mixed_documents() {
        use ElementFamily::*;
        assert_eq!(Paragraph.mode(), EditMode::Coedit);
        for family in [Table, Drawing, Field, Other] {
            assert_eq!(family.mode(), EditMode::Sequential);
            let mut regions = BTreeMap::from([(BODY, (family, "complex".into()))]);
            assert!(matches!(
                DocxCoeditSession::new(document(), regions.clone()),
                Err(Error::SequentialRequired)
            ));
            regions.insert(TITLE, (Paragraph, "simple".into()));
            let mut doc = DocxCoeditSession::new(document(), regions).unwrap();
            let a = access(document(), 1);
            let session = doc.join(a).unwrap();
            assert_eq!(doc.read(session, a, TITLE).unwrap().text, Some("simple"));
            assert!(matches!(
                doc.read(session, a, BODY),
                Err(Error::SequentialRequired)
            ));
        }
    }

    #[test]
    fn disjoint_edits_converge_and_clean_exit_releases_only_one_writer() {
        let mut doc = open(document());
        let (a, b) = (access(document(), 1), access(document(), 2));
        let alice = doc.join(a).unwrap();
        let bob = doc.join(b).unwrap();
        let title = doc.read(alice, a, TITLE).unwrap().base;
        let body = doc.read(bob, b, BODY).unwrap().base;
        doc.queue(title, a, replace("new title")).unwrap();
        doc.queue(body, b, replace("new body")).unwrap();
        for (session, live) in [(bob, b), (alice, a)] {
            let merge = doc.flush(session, live).unwrap();
            assert_eq!(merge.applied, 1);
            assert!(merge.conflicts.is_empty());
        }
        let Exit::Clean { confirmed } = doc.safe_exit(alice, a).unwrap() else {
            panic!("all of Alice's edits were confirmed")
        };
        assert!(matches!(confirmed.as_slice(), [r] if r.author == alice && r.paragraph == TITLE));
        assert_eq!(doc.presence(bob, b).unwrap(), [bob.user_id()]);
        assert_eq!(
            doc.queue(title, a, Change::Delete),
            Err(Error::SessionSuperseded)
        );
        for (id, text) in [(TITLE, "new title"), (BODY, "new body")] {
            let view = doc.read(bob, b, id).unwrap();
            assert_eq!((view.base.version(), view.text), (1, Some(text)));
        }
    }

    #[test]
    fn reconnect_fences_late_edits_and_exit_preserves_all_three_journal_states() {
        let mut doc = open(document());
        let (a, b) = (access(document(), 1), access(document(), 2));
        let old = doc.join(a).unwrap();
        let peer = doc.join(b).unwrap();
        let title = doc.read(old, a, TITLE).unwrap().base;
        let body = doc.read(old, a, BODY).unwrap().base;
        doc.queue(title, a, replace("mine")).unwrap();
        doc.queue(body, a, replace("independent")).unwrap();
        doc.disconnect(old, a).unwrap();
        assert_eq!(doc.queue(body, a, Change::Delete), Err(Error::Disconnected));
        let competing = doc.read(peer, b, TITLE).unwrap().base;
        doc.queue(competing, b, replace("theirs")).unwrap();
        assert_eq!(doc.flush(peer, b).unwrap().applied, 1);

        let (new, merge) = doc
            .reconnect(old, |scope| {
                assert_eq!(scope, document());
                access(scope, 1)
            })
            .unwrap();
        assert_ne!(old, new);
        assert_eq!(merge.applied, 1);
        let [conflict] = merge.conflicts.as_slice() else {
            panic!("expected one contested paragraph")
        };
        assert_eq!(conflict.confirmed.author, peer);
        assert!(conflict.confirmed.change == replace("theirs"));
        assert_eq!(conflict.proposed.author, old);
        assert!(conflict.proposed.change == replace("mine"));
        assert_eq!(
            doc.queue(title, a, Change::Delete),
            Err(Error::SessionSuperseded)
        );
        assert!(matches!(
            doc.reconnect(old, |_| a),
            Err(Error::SessionSuperseded)
        ));
        assert!(matches!(
            doc.safe_exit(old, a),
            Err(Error::SessionSuperseded)
        ));
        let draft = doc.read(new, a, BODY).unwrap().base;
        doc.queue(draft, a, Change::Delete).unwrap();
        doc.disconnect(new, a).unwrap();
        let Exit::RecoveryRequired(journal) = doc.safe_exit(new, a).unwrap() else {
            panic!("a conflict and a draft both require recovery")
        };
        assert!(journal.conflicted.as_slice() == std::slice::from_ref(&conflict.proposed));
        assert!(
            matches!(journal.confirmed.as_slice(), [r] if r.author == old && r.change == replace("independent"))
        );
        assert!(
            matches!(journal.pending.as_slice(), [r] if r.author == new && r.change == Change::Delete)
        );
        assert_eq!(doc.read(peer, b, TITLE).unwrap().text, Some("theirs"));
        assert_eq!(doc.read(peer, b, BODY).unwrap().text, Some("independent"));
    }

    #[test]
    fn a_pending_or_conflicted_deletion_alone_requires_recovery() {
        for publish in [false, true] {
            let mut doc = open(document());
            let (a, b) = (access(document(), 1), access(document(), 2));
            let alice = doc.join(a).unwrap();
            let bob = doc.join(b).unwrap();
            let stale = doc.read(alice, a, TITLE).unwrap().base;
            let current = doc.read(bob, b, TITLE).unwrap().base;
            doc.queue(current, b, replace("peer")).unwrap();
            assert_eq!(doc.flush(bob, b).unwrap().applied, 1);
            doc.queue(stale, a, Change::Delete).unwrap();
            if publish {
                let merge = doc.flush(alice, a).unwrap();
                assert_eq!(merge.applied, 0);
                assert_eq!(merge.conflicts.len(), 1);
            }
            let Exit::RecoveryRequired(journal) = doc.safe_exit(alice, a).unwrap() else {
                panic!("unpublished deletion requires recovery")
            };
            assert!(journal.confirmed.is_empty());
            let proposals = if publish {
                assert!(journal.pending.is_empty());
                journal.conflicted
            } else {
                assert!(journal.conflicted.is_empty());
                journal.pending
            };
            assert!(
                matches!(proposals.as_slice(), [r] if r.author == alice && r.change == Change::Delete)
            );
            assert_eq!(doc.read(bob, b, TITLE).unwrap().text, Some("peer"));
        }
    }

    #[test]
    fn reconnect_denial_is_terminal_and_never_replays_the_queue() {
        let a = access(document(), 1);
        let grant = a.grant.unwrap();
        for fresh in [
            Access { grant: None, ..a },
            Access {
                now: grant.expires_at,
                ..a
            },
            Access {
                grant: Some(Grant {
                    grant_id: 8,
                    ..grant
                }),
                ..a
            },
        ] {
            let mut doc = open(document());
            let old = doc.join(a).unwrap();
            let base = doc.read(old, a, TITLE).unwrap().base;
            doc.queue(base, a, Change::Delete).unwrap();
            doc.disconnect(old, a).unwrap();
            assert!(matches!(
                doc.reconnect(old, |_| fresh),
                Err(Error::AccessRevoked)
            ));
            assert!(matches!(
                doc.reconnect(old, |_| a),
                Err(Error::SessionSuperseded)
            ));
            assert_eq!(
                doc.queue(base, a, Change::Delete),
                Err(Error::SessionSuperseded)
            );
            let b = access(document(), 2);
            let peer = doc.join(b).unwrap();
            assert_eq!(doc.read(peer, b, TITLE).unwrap().text, Some("title"));
        }
    }

    #[test]
    fn revoked_epoch_cannot_write_after_a_new_grant_or_evict_its_holder() {
        let mut doc = open(document());
        let a = access(document(), 1);
        let old = doc.join(a).unwrap();
        let base = doc.read(old, a, BODY).unwrap().base;
        let revoked = a.grant.unwrap();
        doc.revoke(revoked);
        let fresh = Access {
            grant: Some(Grant {
                grant_id: 8,
                ..revoked
            }),
            ..a
        };
        let new = doc.join(fresh).unwrap();
        doc.revoke(revoked);
        assert_eq!(
            doc.queue(base, fresh, Change::Delete),
            Err(Error::SessionSuperseded)
        );
        assert!(matches!(
            doc.reconnect(old, |_| fresh),
            Err(Error::SessionSuperseded)
        ));
        assert_eq!(doc.read(new, fresh, BODY).unwrap().text, Some("body"));
    }

    #[test]
    fn identical_paragraph_and_session_numbers_do_not_cross_scope() {
        let mut doc = open(document());
        let a = access(document(), 1);
        let session = doc.join(a).unwrap();
        let base = doc.read(session, a, TITLE).unwrap().base;
        let b = access(document(), 2);
        assert_eq!(
            doc.queue(base, b, Change::Delete),
            Err(Error::AccessRevoked)
        );
        assert!(matches!(
            doc.safe_exit(session, b),
            Err(Error::AccessRevoked)
        ));
        for scope in [
            DocumentId {
                account_id: MailboxId::new(11).unwrap(),
                ..document()
            },
            DocumentId {
                space_id: SpaceId::new(21).unwrap(),
                ..document()
            },
            DocumentId {
                node_id: NodeId::new(31).unwrap(),
                ..document()
            },
            DocumentId {
                epoch: Generation(5),
                ..document()
            },
        ] {
            let mut other = open(scope);
            let live = access(scope, 1);
            assert_eq!(other.join(a), Err(Error::AccessRevoked));
            let current = other.join(live).unwrap();
            assert_eq!(
                other.queue(base, live, Change::Delete),
                Err(Error::AccessRevoked)
            );
            assert!(matches!(
                other.reconnect(session, |_| live),
                Err(Error::AccessRevoked)
            ));
            assert_eq!(
                other.read(current, live, TITLE).unwrap().text,
                Some("title")
            );
        }
        assert_eq!(doc.read(session, a, TITLE).unwrap().text, Some("title"));
    }
}
