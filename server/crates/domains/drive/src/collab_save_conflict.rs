//! F13 Stage A (#1120). One in-memory editor lock per Drive file on main.
//! The host supplies nondecreasing time, authenticated sessions and fresh grants.
//! Decisions confer no storage authority. Recheck them at the Drive write boundary.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, NodeId, SpaceId, VersionId};
use std::collections::BTreeSet;
use std::num::{NonZeroU128, NonZeroU64};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum App {
    WordSet,
    GridSet,
    SlideSet,
    PdfSet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct File {
    pub space: SpaceId,
    pub node: NodeId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    pub id: VersionId,
    pub revision: NonZeroU64,
    pub parent: Option<VersionId>,
}

/// Supply only for verified read and edit access to this file. Pass None for
/// missing, read-only or revoked access. Re-grants must change the grant epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditGrant {
    pub file: File,
    pub actor: ActorId,
    pub session: NonZeroU128,
    pub grant_epoch: u64,
}

/// Pinned by open. A save advances only the returned handle's base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edit {
    grant: EditGrant,
    app: App,
    base: Version,
    lock_epoch: u64,
}

impl Edit {
    pub fn base(self) -> Version {
        self.base
    }

    pub fn lock_epoch(self) -> u64 {
        self.lock_epoch
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    AccessDenied,
    WrongApp,
    StaleVersion,
    LockHeld { expires_at_secs: u64 },
    LockLost,
    InvalidTtl,
    EpochExhausted,
    RevisionExhausted,
    ReusedVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictReason {
    StaleBase,
    LockExpired,
    LockReplaced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextStep {
    CompareAndKeepBoth,
    ReopenAndSaveAs,
}

/// A proposal for the pending draft, never a successful write. Its history
/// branches from source, even when the current head has advanced (ARCH-046).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConflictCopy {
    pub file: File,
    pub app: App,
    pub actor: ActorId,
    pub session: NonZeroU128,
    pub draft_id: VersionId,
    pub source: Version,
    pub current_head: Version,
    pub reason: ConflictReason,
    pub next_step: NextStep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveOutcome {
    Advanced(Edit),
    ConflictCopy(ConflictCopy),
}

struct Lock {
    holder: EditGrant,
    expires_at_secs: u64,
}

pub struct CollabFile {
    file: File,
    app: App,
    head: Version,
    known_versions: BTreeSet<VersionId>,
    lock_epoch: u64,
    lock: Option<Lock>,
}

fn deadline(now_secs: u64, ttl_secs: u64) -> Result<u64, Error> {
    if ttl_secs == 0 {
        return Err(Error::InvalidTtl);
    }
    now_secs.checked_add(ttl_secs).ok_or(Error::InvalidTtl)
}

impl CollabFile {
    /// Start unlocked. Retain the last issued epoch across reconstruction so
    /// a delayed handle cannot match a later acquisition by the same session.
    pub fn new(file: File, app: App, head: Version, last_epoch: u64) -> Self {
        Self {
            file,
            app,
            head,
            known_versions: std::iter::once(head.id).chain(head.parent).collect(),
            lock_epoch: last_epoch,
            lock: None,
        }
    }

    pub fn head(&self) -> Version {
        self.head
    }

    /// Open for editing and acquire exclusively. Even the holder must use
    /// renew while the lock is live. At the deadline the first valid open wins.
    pub fn open(
        &mut self,
        live: Option<EditGrant>,
        app: App,
        expected_id: VersionId,
        base_revision: u64,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<Edit, Error> {
        let grant = live
            .filter(|g| g.file == self.file)
            .ok_or(Error::AccessDenied)?;
        if app != self.app {
            return Err(Error::WrongApp);
        }
        if expected_id != self.head.id || base_revision != self.head.revision.get() {
            return Err(Error::StaleVersion);
        }
        if let Some(lock) = &self.lock {
            if now_secs < lock.expires_at_secs {
                return Err(Error::LockHeld {
                    expires_at_secs: lock.expires_at_secs,
                });
            }
        }
        let expires_at_secs = deadline(now_secs, ttl_secs)?;
        let lock_epoch = self
            .lock_epoch
            .checked_add(1)
            .ok_or(Error::EpochExhausted)?;
        self.lock_epoch = lock_epoch;
        self.lock = Some(Lock {
            holder: grant,
            expires_at_secs,
        });
        Ok(Edit {
            grant,
            app,
            base: self.head,
            lock_epoch,
        })
    }

    fn check(
        &self,
        edit: Edit,
        live: Option<EditGrant>,
        now_secs: u64,
    ) -> Result<Option<ConflictReason>, Error> {
        if live != Some(edit.grant) || edit.grant.file != self.file {
            return Err(Error::AccessDenied);
        }
        if edit.app != self.app {
            return Err(Error::WrongApp);
        }
        if edit.base != self.head {
            return Ok(Some(ConflictReason::StaleBase));
        }
        match &self.lock {
            Some(lock) if edit.lock_epoch == self.lock_epoch && edit.grant == lock.holder => {
                Ok((now_secs >= lock.expires_at_secs).then_some(ConflictReason::LockExpired))
            }
            _ => Ok(Some(ConflictReason::LockReplaced)),
        }
    }

    /// Return the new deadline. A short retry cannot shorten an existing lock.
    pub fn renew(
        &mut self,
        edit: Edit,
        live: Option<EditGrant>,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<u64, Error> {
        match self.check(edit, live, now_secs)? {
            Some(ConflictReason::StaleBase) => return Err(Error::StaleVersion),
            Some(_) => return Err(Error::LockLost),
            None => {}
        }
        let expires = deadline(now_secs, ttl_secs)?;
        let lock = self.lock.as_mut().ok_or(Error::LockLost)?;
        lock.expires_at_secs = lock.expires_at_secs.max(expires);
        Ok(lock.expires_at_secs)
    }

    /// The host reserves a fresh version ID for the draft. Conflicts change
    /// neither the head nor the lock. Denial reveals no current history.
    pub fn save(
        &mut self,
        edit: Edit,
        live: Option<EditGrant>,
        draft_id: VersionId,
        now_secs: u64,
    ) -> Result<SaveOutcome, Error> {
        let conflict = self.check(edit, live, now_secs)?;
        if self.known_versions.contains(&draft_id)
            || draft_id == edit.base.id
            || Some(draft_id) == edit.base.parent
        {
            return Err(Error::ReusedVersion);
        }
        if let Some(reason) = conflict {
            let next_step = match reason {
                ConflictReason::StaleBase => NextStep::CompareAndKeepBoth,
                ConflictReason::LockExpired | ConflictReason::LockReplaced => {
                    NextStep::ReopenAndSaveAs
                }
            };
            return Ok(SaveOutcome::ConflictCopy(ConflictCopy {
                file: self.file,
                app: self.app,
                actor: edit.grant.actor,
                session: edit.grant.session,
                draft_id,
                source: edit.base,
                current_head: self.head,
                reason,
                next_step,
            }));
        }
        let revision = self
            .head
            .revision
            .checked_add(1)
            .ok_or(Error::RevisionExhausted)?;
        self.known_versions.insert(draft_id);
        self.head = Version {
            id: draft_id,
            revision,
            parent: Some(edit.base.id),
        };
        Ok(SaveOutcome::Advanced(Edit {
            base: self.head,
            ..edit
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: i64) -> VersionId {
        VersionId::new(n).unwrap()
    }

    fn grant(session: u128) -> EditGrant {
        EditGrant {
            file: File {
                space: SpaceId::new(1).unwrap(),
                node: NodeId::new(2).unwrap(),
            },
            actor: ActorId::new(3).unwrap(),
            session: NonZeroU128::new(session).unwrap(),
            grant_epoch: 4,
        }
    }

    fn file() -> CollabFile {
        let head = Version {
            id: id(20),
            revision: NonZeroU64::new(7).unwrap(),
            parent: Some(id(15)),
        };
        CollabFile::new(grant(1).file, App::GridSet, head, 8)
    }

    fn open(file: &mut CollabFile, session: u128, now: u64) -> Result<Edit, Error> {
        file.open(Some(grant(session)), App::GridSet, id(20), 7, now, 10)
    }

    #[test]
    fn open_requires_live_file_access_app_and_both_version_fields() {
        let mut f = file();
        let mut other = grant(1);
        other.file.node = NodeId::new(99).unwrap();
        for denied in [None, Some(other)] {
            assert_eq!(
                f.open(denied, App::WordSet, id(15), 1, 0, 10),
                Err(Error::AccessDenied)
            );
        }
        let live = Some(grant(1));
        assert_eq!(
            f.open(live, App::SlideSet, id(20), 7, 0, 10),
            Err(Error::WrongApp)
        );
        for (version, revision) in [(15, 7), (20, 6), (20, 8)] {
            assert_eq!(
                f.open(live, App::GridSet, id(version), revision, 0, 10),
                Err(Error::StaleVersion)
            );
        }
        assert_eq!(open(&mut f, 1, 0).unwrap().lock_epoch(), 9);
    }

    #[test]
    fn revocation_or_changed_identity_blocks_renewal_save_and_conflict_disclosure() {
        let mut f = file();
        let edit = open(&mut f, 1, 0).unwrap();
        let changed_actor = EditGrant {
            actor: ActorId::new(42).unwrap(),
            ..grant(1)
        };
        let regranted = EditGrant {
            grant_epoch: 5,
            ..grant(1)
        };
        for live in [None, Some(grant(2)), Some(changed_actor), Some(regranted)] {
            assert_eq!(f.renew(edit, live, 5, 20), Err(Error::AccessDenied));
            assert_eq!(f.save(edit, live, id(21), 5), Err(Error::AccessDenied));
        }
        assert_eq!(f.head(), edit.base());
        let next = open(&mut f, 2, 10).unwrap();
        assert!(matches!(
            f.save(next, Some(grant(2)), id(21), 11),
            Ok(SaveOutcome::Advanced(_))
        ));
        assert_eq!(f.save(edit, None, id(22), 12), Err(Error::AccessDenied));
        assert_eq!(f.head().id, id(21));
    }

    #[test]
    fn renewal_extends_exclusion_until_exact_deadline_then_only_one_session_wins() {
        let mut f = file();
        let first = open(&mut f, 1, 0).unwrap();
        let live = Some(grant(1));
        assert_eq!(f.renew(first, live, 5, 15), Ok(20));
        assert_eq!(f.renew(first, live, 6, 1), Ok(20));
        for session in [1, 2] {
            assert_eq!(
                open(&mut f, session, 19),
                Err(Error::LockHeld {
                    expires_at_secs: 20
                })
            );
        }
        assert_eq!(f.renew(first, live, 20, 10), Err(Error::LockLost));
        assert!(matches!(
            f.save(first, live, id(21), 20),
            Ok(SaveOutcome::ConflictCopy(ConflictCopy {
                reason: ConflictReason::LockExpired,
                next_step: NextStep::ReopenAndSaveAs,
                ..
            }))
        ));
        let second = open(&mut f, 2, 20).unwrap();
        assert_eq!(second.lock_epoch(), 10);
        assert_eq!(
            open(&mut f, 3, 20),
            Err(Error::LockHeld {
                expires_at_secs: 30
            })
        );
        assert_eq!(f.renew(first, live, 20, 60), Err(Error::LockLost));
        assert!(matches!(
            f.save(first, live, id(21), 20),
            Ok(SaveOutcome::ConflictCopy(ConflictCopy {
                reason: ConflictReason::LockReplaced,
                ..
            }))
        ));
        assert_eq!(f.head(), first.base());
        assert_eq!(f.renew(second, Some(grant(2)), 21, 10), Ok(31));
    }

    #[test]
    fn same_session_reacquisition_fences_its_old_handle() {
        let mut f = file();
        let old = open(&mut f, 1, 0).unwrap();
        let new = open(&mut f, 1, 11).unwrap();
        let live = Some(grant(1));
        assert_eq!(f.renew(old, live, 12, 10), Err(Error::LockLost));
        assert!(matches!(
            f.save(old, live, id(21), 12),
            Ok(SaveOutcome::ConflictCopy(_))
        ));
        assert!(matches!(
            f.save(new, live, id(21), 12),
            Ok(SaveOutcome::Advanced(_))
        ));
    }

    #[test]
    fn stale_draft_preserves_its_own_history_and_the_winning_head() {
        let mut f = file();
        let stale = open(&mut f, 1, 0).unwrap();
        let editor = open(&mut f, 2, 10).unwrap();
        let live = Some(grant(2));
        let SaveOutcome::Advanced(updated) = f.save(editor, live, id(35), 11).unwrap() else {
            panic!("live edit should advance the head");
        };
        assert_eq!(updated.base().revision.get(), 8);
        assert_eq!(updated.base().parent, Some(id(20)));
        assert_eq!(updated.lock_epoch(), editor.lock_epoch());
        assert_eq!(f.renew(editor, live, 12, 10), Err(Error::StaleVersion));
        // Even the current holder can have an older save still in flight.
        assert!(matches!(
            f.save(editor, live, id(36), 12),
            Ok(SaveOutcome::ConflictCopy(ConflictCopy {
                reason: ConflictReason::StaleBase,
                ..
            }))
        ));
        assert_eq!(f.head(), updated.base());
        assert!(matches!(
            f.save(updated, live, id(40), 12),
            Ok(SaveOutcome::Advanced(_))
        ));
        let head = Version {
            id: id(40),
            revision: NonZeroU64::new(9).unwrap(),
            parent: Some(id(35)),
        };
        let expected = SaveOutcome::ConflictCopy(ConflictCopy {
            file: grant(1).file,
            app: App::GridSet,
            actor: grant(1).actor,
            session: grant(1).session,
            draft_id: id(41),
            source: stale.base(),
            current_head: head,
            reason: ConflictReason::StaleBase,
            next_step: NextStep::CompareAndKeepBoth,
        });
        assert_eq!(stale.base().parent, Some(id(15)));
        for now in [13, 14] {
            assert_eq!(f.save(stale, Some(grant(1)), id(41), now), Ok(expected));
            assert_eq!(f.head(), head);
        }
    }

    #[test]
    fn invalid_ttl_and_exhausted_epoch_leave_the_lock_unchanged() {
        let mut f = file();
        let live = Some(grant(1));
        for ttl in [0, u64::MAX] {
            assert_eq!(
                f.open(live, App::GridSet, id(20), 7, 1, ttl),
                Err(Error::InvalidTtl)
            );
        }
        f.lock_epoch = u64::MAX - 1;
        let edit = open(&mut f, 1, 1).unwrap();
        assert_eq!(edit.lock_epoch(), u64::MAX);
        assert_eq!(f.renew(edit, live, 2, u64::MAX), Err(Error::InvalidTtl));
        assert_eq!(open(&mut f, 2, 11), Err(Error::EpochExhausted));
        assert_eq!(f.lock_epoch, u64::MAX);
        assert_eq!(f.lock.as_ref().unwrap().expires_at_secs, 11);
    }

    #[test]
    fn reused_ids_and_revision_overflow_never_mutate_history() {
        let mut f = file();
        f.head.revision = NonZeroU64::MAX;
        let live = Some(grant(1));
        let edit = f.open(live, App::GridSet, id(20), u64::MAX, 0, 10).unwrap();
        for reused in [15, 20] {
            assert_eq!(f.save(edit, live, id(reused), 1), Err(Error::ReusedVersion));
        }
        assert_eq!(f.save(edit, live, id(21), 1), Err(Error::RevisionExhausted));
        assert_eq!(f.head(), edit.base());
        assert_eq!(f.renew(edit, live, 1, 10), Ok(11));
    }
}
