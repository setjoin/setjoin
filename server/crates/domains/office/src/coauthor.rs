//! P06 in-memory paragraph collaboration. A trusted host supplies the qualified
//! paragraphs, a unique document epoch and fresh authority on every call.
#![forbid(unsafe_code)]

use std::collections::{btree_map::Entry, BTreeMap};
use std::sync::Arc;
use std::time::SystemTime;

use setjoin_contracts::ids::{ActorId, Generation, MailboxId, NodeId, SpaceId};
pub use setjoin_mime::office::OfficeFamily;

pub use crate::offline::Owner;

/// Stable within a document epoch, independent of position and deletion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ParagraphId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DocumentId {
    pub account_id: MailboxId,
    pub space_id: SpaceId,
    pub node_id: NodeId,
    pub epoch: Generation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub user_id: ActorId,
    pub document: DocumentId,
    pub grant_id: u64,
    pub expires_at: SystemTime,
}

/// Supply a grant only for confirmed live read, write and co-author access.
/// Missing or indeterminate authority is a revocation for the active session.
#[derive(Clone, Copy)]
pub struct Access {
    pub active: Owner,
    pub grant: Option<Grant>,
    pub now: SystemTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    SequentialRequired,
    AccessRevoked,
    SessionSuperseded,
    AlreadyJoined,
    Disconnected,
    InvalidBase,
    Exhausted,
}

impl Access {
    fn verify(self, document: DocumentId) -> Result<Grant, Error> {
        self.grant
            .filter(|grant| {
                self.active.account_id == document.account_id
                    && self.active.user_id == grant.user_id
                    && grant.document == document
                    && self.now < grant.expires_at
            })
            .ok_or(Error::AccessRevoked)
    }
}

/// Server-issued handle. A reconnect rotates the serial even for the same grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    document: DocumentId,
    user_id: ActorId,
    serial: u64,
}

impl Session {
    pub fn user_id(self) -> ActorId {
        self.user_id
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum Change {
    Replace(Arc<str>),
    Delete,
}

/// The session is the origin of the edit, including after a reconnect.
#[derive(Clone, PartialEq, Eq)]
pub struct Revision {
    pub author: Session,
    pub paragraph: ParagraphId,
    pub base: u64,
    pub change: Change,
}

impl Revision {
    // Admission excludes u64::MAX as an editable base.
    fn version(&self) -> u64 {
        self.base + 1
    }
}

pub struct Paragraph<'a> {
    pub version: u64,
    /// None is a tombstone, distinct from a blank paragraph.
    pub text: Option<&'a str>,
}

pub struct Conflict {
    pub confirmed: Revision,
    pub proposed: Revision,
}

#[must_use]
#[derive(Default)]
pub struct Merge {
    pub applied: usize,
    pub conflicts: Vec<Conflict>,
}

/// Private handoff for the exiting author. Never include a peer's text here.
#[must_use]
#[derive(Default)]
pub struct Exit {
    pub confirmed: Vec<Revision>,
    pub pending: Vec<Revision>,
    pub conflicted: Vec<Revision>,
}

struct Member {
    grant: Grant,
    session: Session,
    connected: bool,
    journal: Exit,
}

/// One room per document epoch, with one current session per user.
pub struct Room {
    document: DocumentId,
    initial: BTreeMap<ParagraphId, String>,
    heads: BTreeMap<ParagraphId, Revision>,
    members: BTreeMap<ActorId, Member>,
    serial: u64,
}

impl Room {
    /// The host must omit complex regions and any unqualified paragraphs.
    pub fn new(
        document: DocumentId,
        family: OfficeFamily,
        qualified: BTreeMap<ParagraphId, String>,
    ) -> Result<Self, Error> {
        if family != OfficeFamily::Word || qualified.is_empty() {
            return Err(Error::SequentialRequired);
        }
        Ok(Self {
            document,
            initial: qualified,
            heads: BTreeMap::new(),
            members: BTreeMap::new(),
            serial: 0,
        })
    }

    fn issue(&mut self, user_id: ActorId) -> Result<Session, Error> {
        self.serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(Session {
            document: self.document,
            user_id,
            serial: self.serial,
        })
    }

    pub fn join(&mut self, access: Access) -> Result<Session, Error> {
        let grant = access.verify(self.document)?;
        self.expire(access.now);
        if self.members.contains_key(&grant.user_id) {
            return Err(Error::AlreadyJoined);
        }
        let session = self.issue(grant.user_id)?;
        self.members.insert(
            grant.user_id,
            Member {
                grant,
                session,
                connected: true,
                journal: Exit::default(),
            },
        );
        Ok(session)
    }

    fn expire(&mut self, now: SystemTime) {
        self.members
            .retain(|_, member| now < member.grant.expires_at);
    }

    /// Remove only the revoked grant. A delayed notice cannot evict a new grant.
    pub fn revoke(&mut self, grant: Grant) {
        if let Entry::Occupied(entry) = self.members.entry(grant.user_id) {
            if entry.get().grant == grant {
                entry.remove();
            }
        }
    }

    fn check(&mut self, session: Session, access: Access) -> Result<&mut Member, Error> {
        // A foreign caller or an old connection must never evict the current one.
        if session.document != self.document
            || access.active.account_id != self.document.account_id
            || access.active.user_id != session.user_id
        {
            return Err(Error::AccessRevoked);
        }
        let Entry::Occupied(entry) = self.members.entry(session.user_id) else {
            return Err(Error::SessionSuperseded);
        };
        if entry.get().session != session {
            return Err(Error::SessionSuperseded);
        }
        if access.verify(self.document) != Ok(entry.get().grant) {
            entry.remove();
            return Err(Error::AccessRevoked);
        }
        Ok(entry.into_mut())
    }

    fn connected(&mut self, session: Session, access: Access) -> Result<(), Error> {
        if !self.check(session, access)?.connected {
            return Err(Error::Disconnected);
        }
        Ok(())
    }

    pub fn presence(&mut self, session: Session, access: Access) -> Result<Vec<ActorId>, Error> {
        self.connected(session, access)?;
        self.expire(access.now);
        Ok(self
            .members
            .values()
            .filter(|m| m.connected)
            .map(|m| m.session.user_id)
            .collect())
    }

    pub fn read(
        &mut self,
        session: Session,
        access: Access,
        paragraph: ParagraphId,
    ) -> Result<Paragraph<'_>, Error> {
        self.connected(session, access)?;
        if let Some(head) = self.heads.get(&paragraph) {
            return Ok(Paragraph {
                version: head.version(),
                text: match &head.change {
                    Change::Replace(text) => Some(text),
                    Change::Delete => None,
                },
            });
        }
        let text = self
            .initial
            .get(&paragraph)
            .ok_or(Error::SequentialRequired)?;
        Ok(Paragraph {
            version: 0,
            text: Some(text),
        })
    }

    /// Stage against the observed paragraph version. Reject future bases before
    /// another author's intervening edit can make one appear current.
    pub fn queue(
        &mut self,
        session: Session,
        access: Access,
        paragraph: ParagraphId,
        base: u64,
        change: Change,
    ) -> Result<(), Error> {
        let current = self.read(session, access, paragraph)?.version;
        if base > current {
            return Err(Error::InvalidBase);
        }
        if base == u64::MAX {
            return Err(Error::Exhausted);
        }
        let member = self
            .members
            .get_mut(&session.user_id)
            .ok_or(Error::SessionSuperseded)?;
        member.journal.pending.push(Revision {
            author: session,
            paragraph,
            base,
            change,
        });
        Ok(())
    }

    /// Publish queued edits in order. A conflict leaves the head unchanged and
    /// does not prevent publication of an independent paragraph.
    pub fn flush(&mut self, session: Session, access: Access) -> Result<Merge, Error> {
        self.connected(session, access)?;
        self.publish(session)
    }

    fn publish(&mut self, session: Session) -> Result<Merge, Error> {
        let journal = &mut self
            .members
            .get_mut(&session.user_id)
            .ok_or(Error::SessionSuperseded)?
            .journal;
        let mut result = Merge::default();
        for proposed in journal.pending.drain(..) {
            if let Some(head) = self.heads.get(&proposed.paragraph) {
                if head.version() != proposed.base {
                    journal.conflicted.push(proposed.clone());
                    result.conflicts.push(Conflict {
                        confirmed: head.clone(),
                        proposed,
                    });
                    continue;
                }
            }
            self.heads.insert(proposed.paragraph, proposed.clone());
            journal.confirmed.push(proposed);
            result.applied += 1;
        }
        Ok(result)
    }

    pub fn disconnect(&mut self, session: Session, access: Access) -> Result<(), Error> {
        self.check(session, access)?.connected = false;
        Ok(())
    }

    /// Reauthorize and fence the old connection before replaying its queue.
    pub fn reconnect(&mut self, old: Session, access: Access) -> Result<(Session, Merge), Error> {
        self.check(old, access)?;
        let session = self.issue(old.user_id)?;
        let member = self
            .members
            .get_mut(&old.user_id)
            .ok_or(Error::SessionSuperseded)?;
        member.session = session;
        member.connected = true;
        Ok((session, self.publish(session)?))
    }

    /// Drain only this author's journal. Confirmed heads remain published and
    /// unfinished edits are returned for recovery without implicitly saving them.
    pub fn safe_exit(&mut self, session: Session, access: Access) -> Result<Exit, Error> {
        self.check(session, access)?;
        self.members
            .remove(&session.user_id)
            .map(|m| m.journal)
            .ok_or(Error::SessionSuperseded)
    }
}

#[cfg(test)]
#[path = "coauthor/coauthor_tests.rs"]
mod tests;
