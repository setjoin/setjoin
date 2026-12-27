//! P03 Stage A. The host supplies authoritative history, live access and
//! independently fetched content. No document bytes or grants are stored.
#![forbid(unsafe_code)]

use crate::coauthor::DocumentId;
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{Digest as _, Sha256};
use std::time::SystemTime;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub document: DocumentId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    pub scope: Scope,
    pub revision: u64,
    pub sha256: Digest,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Protections {
    pub legal_hold: bool,
    pub delete_protected: bool,
}

impl Protections {
    fn union(self, other: Self) -> Self {
        Self {
            legal_hold: self.legal_hold || other.legal_hold,
            delete_protected: self.delete_protected || other.delete_protected,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub version: Version,
    pub author: ActorId,
    pub recorded_at: SystemTime,
    pub deleted: bool,
    pub protections: Protections,
    /// Revision in this document epoch. The preceding entry remains the parent.
    pub restored_from: Option<u64>,
}

/// A confirmed history read grant, optionally including write permission.
#[derive(Clone, Copy)]
pub struct Grant {
    pub actor: ActorId,
    pub scope: Scope,
    pub generation: Generation,
    pub expires_at: SystemTime,
    pub can_write: bool,
}

/// Trusted active session and document facts, resolved anew on each call.
/// Use None for missing, revoked or indeterminate access.
#[derive(Clone, Copy)]
pub struct Access {
    pub actor: ActorId,
    pub scope: Scope,
    pub current_generation: Generation,
    pub now: SystemTime,
    pub grant: Option<Grant>,
    pub deleted: bool,
    pub protections: Protections,
}

/// The host supplies None if the revision is no longer available.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub version: Version,
    pub bytes: Option<&'a [u8]>,
}

/// Ordered comparison, bound to the viewer. A pin conveys no authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiffPin {
    actor: ActorId,
    source: Version,
    base: Version,
}

impl DiffPin {
    pub fn source(self) -> Version {
        self.source
    }

    pub fn base(self) -> Version {
        self.base
    }
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreOutcome {
    Published(Entry),
    /// Retain the proposal for explicit review. Never rebase it automatically.
    Branch {
        proposal: DiffPin,
        current: Version,
        protections: Protections,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    WrongScope,
    Denied,
    InvalidHistory,
    Unavailable,
    Integrity,
    SameRevision,
    RevisionOverflow,
    Capacity,
}

pub struct History {
    scope: Scope,
    entries: Vec<Entry>,
}

impl History {
    /// Load trusted metadata in revision order, oldest first. Never sort or
    /// deduplicate conflicting rows into an apparently valid head.
    pub fn load(scope: Scope, entries: Vec<Entry>) -> Result<Self, Error> {
        if scope.tenant_id <= 0 {
            return Err(Error::WrongScope);
        }
        let mut previous = 0;
        for (index, entry) in entries.iter().enumerate() {
            let version = entry.version;
            if version.scope != scope {
                return Err(Error::WrongScope);
            }
            if version.revision <= previous {
                return Err(Error::InvalidHistory);
            }
            if !entry.deleted && version.sha256 == Digest([0; 32]) {
                return Err(Error::Integrity);
            }
            if let Some(source) = entry.restored_from {
                let prior = entries.get(..index).ok_or(Error::InvalidHistory)?;
                let original = Self::lookup(prior, source).ok_or(Error::InvalidHistory)?;
                if original.version.sha256 != version.sha256 {
                    return Err(Error::Integrity);
                }
            }
            previous = version.revision;
        }
        if entries.is_empty() {
            return Err(Error::InvalidHistory);
        }
        Ok(Self { scope, entries })
    }

    fn authorize(&self, access: Access, write: bool) -> Result<Entry, Error> {
        if access.scope != self.scope {
            return Err(Error::WrongScope);
        }
        let grant = access.grant.ok_or(Error::Denied)?;
        if grant.scope != self.scope
            || grant.actor != access.actor
            || grant.generation != access.current_generation
            || access.now >= grant.expires_at
            || (write && !grant.can_write)
        {
            return Err(Error::Denied);
        }
        self.entries
            .last()
            .copied()
            .filter(|head| !access.deleted && !head.deleted)
            .ok_or(Error::Unavailable)
    }

    pub fn timeline(&self, access: Access) -> Result<&[Entry], Error> {
        self.authorize(access, false)?;
        Ok(&self.entries)
    }

    fn lookup(entries: &[Entry], revision: u64) -> Option<&Entry> {
        let index = entries
            .binary_search_by_key(&revision, |entry| entry.version.revision)
            .ok()?;
        entries.get(index)
    }

    fn resolve(&self, version: Version) -> Result<Entry, Error> {
        if version.scope != self.scope {
            return Err(Error::WrongScope);
        }
        let entry = Self::lookup(&self.entries, version.revision).ok_or(Error::Unavailable)?;
        if entry.deleted {
            return Err(Error::Unavailable);
        }
        if entry.version.sha256 != version.sha256 {
            return Err(Error::Integrity);
        }
        Ok(*entry)
    }

    fn verify(&self, snapshot: Snapshot<'_>) -> Result<Entry, Error> {
        let entry = self.resolve(snapshot.version)?;
        let bytes = snapshot.bytes.ok_or(Error::Unavailable)?;
        if Digest(Sha256::digest(bytes).into()) != entry.version.sha256 {
            return Err(Error::Integrity);
        }
        Ok(entry)
    }

    /// Compare any two live revisions. Only a base still at the head can publish.
    pub fn pin_diff(
        &self,
        access: Access,
        source: Snapshot<'_>,
        base: Snapshot<'_>,
    ) -> Result<DiffPin, Error> {
        self.authorize(access, false)?;
        self.verify(source)?;
        self.verify(base)?;
        if source.version == base.version {
            return Err(Error::SameRevision);
        }
        Ok(DiffPin {
            actor: access.actor,
            source: source.version,
            base: base.version,
        })
    }

    /// Recheck the pin against the latest timeline and freshly fetched source.
    /// Only the successful path appends. No ACL or author comes from the source.
    pub fn restore(
        &mut self,
        access: Access,
        pin: DiffPin,
        source: Snapshot<'_>,
    ) -> Result<RestoreOutcome, Error> {
        let head = self.authorize(access, true)?;
        if pin.actor != access.actor {
            return Err(Error::Denied);
        }
        let base = self.resolve(pin.base)?;
        let source = self.verify(source)?;
        if source.version != pin.source {
            return Err(Error::Integrity);
        }
        let protections = access
            .protections
            .union(head.protections)
            .union(base.protections)
            .union(source.protections);
        if head.version != pin.base {
            return Ok(RestoreOutcome::Branch {
                proposal: pin,
                current: head.version,
                protections,
            });
        }
        let revision = head
            .version
            .revision
            .checked_add(1)
            .ok_or(Error::RevisionOverflow)?;
        let restored = Entry {
            version: Version {
                revision,
                ..source.version
            },
            author: access.actor,
            recorded_at: access.now,
            deleted: false,
            protections,
            restored_from: Some(source.version.revision),
        };
        self.entries.try_reserve(1).map_err(|_| Error::Capacity)?;
        self.entries.push(restored);
        Ok(RestoreOutcome::Published(restored))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{MailboxId, NodeId, SpaceId};
    use std::time::{Duration, UNIX_EPOCH};

    fn scope() -> Scope {
        Scope {
            tenant_id: 1,
            document: DocumentId {
                account_id: MailboxId::new(2).unwrap(),
                space_id: SpaceId::new(3).unwrap(),
                node_id: NodeId::new(4).unwrap(),
                epoch: Generation(5),
            },
        }
    }

    fn access() -> Access {
        let grant = Grant {
            scope: scope(),
            actor: ActorId::new(7).unwrap(),
            generation: Generation(8),
            expires_at: UNIX_EPOCH + Duration::from_secs(60),
            can_write: true,
        };
        Access {
            actor: grant.actor,
            scope: grant.scope,
            now: UNIX_EPOCH + Duration::from_secs(30),
            current_generation: grant.generation,
            grant: Some(grant),
            deleted: false,
            protections: Protections::default(),
        }
    }

    fn edit(revision: u64, bytes: &[u8]) -> Entry {
        Entry {
            version: Version {
                scope: scope(),
                revision,
                sha256: Digest(Sha256::digest(bytes).into()),
            },
            author: ActorId::new(6).unwrap(),
            recorded_at: UNIX_EPOCH,
            deleted: false,
            protections: Protections::default(),
            restored_from: None,
        }
    }

    fn source() -> Snapshot<'static> {
        Snapshot {
            version: edit(1, b"old").version,
            bytes: Some(b"old"),
        }
    }

    fn base() -> Snapshot<'static> {
        Snapshot {
            version: edit(3, b"new").version,
            bytes: Some(b"new"),
        }
    }

    fn history() -> History {
        let mut first = edit(1, b"old");
        first.protections.legal_hold = true;
        let mut last = edit(3, b"new");
        last.protections.delete_protected = true;
        History::load(scope(), vec![first, last]).unwrap()
    }

    #[test]
    fn restore_appends_with_provenance_and_preserves_both_protections() {
        let mut history = history();
        let access = access();
        let before = history.timeline(access).unwrap().to_vec();
        let pin = history.pin_diff(access, source(), base()).unwrap();
        assert_eq!(pin.source(), source().version);
        assert_eq!(pin.base(), base().version);
        let mut expected = edit(4, b"old");
        expected.author = access.actor;
        expected.recorded_at = access.now;
        expected.restored_from = Some(1);
        expected.protections.legal_hold = true;
        expected.protections.delete_protected = true;
        assert_eq!(
            history.restore(access, pin, source()),
            Ok(RestoreOutcome::Published(expected))
        );
        let mut after = before;
        after.push(expected);
        assert_eq!(history.timeline(access).unwrap(), after.as_slice());
        assert!(History::load(scope(), after).is_ok());
    }

    #[test]
    fn live_policy_is_carried_forward_and_pin_replay_cannot_publish_twice() {
        let mut history = History::load(scope(), vec![edit(1, b"old"), edit(3, b"new")]).unwrap();
        let mut live = access();
        let pin = history.pin_diff(live, source(), base()).unwrap();
        live.protections.legal_hold = true;
        live.protections.delete_protected = true;
        assert!(matches!(
            history.restore(live, pin, source()),
            Ok(RestoreOutcome::Published(entry)) if entry.protections == live.protections
        ));
        assert!(matches!(
            history.restore(live, pin, source()),
            Ok(RestoreOutcome::Branch { current, .. }) if current.revision == 4
        ));
        assert_eq!(history.timeline(live).unwrap().len(), 3);
    }

    #[test]
    fn concurrent_edit_even_with_identical_bytes_returns_a_branch() {
        let mut access = access();
        let history = history();
        let pin = history.pin_diff(access, source(), base()).unwrap();
        let mut entries = history.timeline(access).unwrap().to_vec();
        let concurrent = edit(4, b"new");
        entries.push(concurrent);
        let mut latest = History::load(scope(), entries.clone()).unwrap();
        access.now += Duration::from_secs(1);
        assert_eq!(
            latest.restore(access, pin, source()),
            Ok(RestoreOutcome::Branch {
                proposal: pin,
                current: concurrent.version,
                protections: Protections {
                    legal_hold: true,
                    delete_protected: true,
                },
            })
        );
        assert_eq!(latest.timeline(access).unwrap(), entries.as_slice());
    }

    #[test]
    fn read_pin_never_substitutes_for_current_write_authority() {
        let mut history = history();
        let live = access();
        let grant = live.grant.unwrap();
        let reader = Access {
            grant: Some(Grant {
                can_write: false,
                ..grant
            }),
            ..live
        };
        let pin = history.pin_diff(reader, source(), base()).unwrap();
        let revoked = Access {
            grant: None,
            ..live
        };
        assert_eq!(history.timeline(revoked), Err(Error::Denied));
        assert_eq!(
            history.pin_diff(revoked, source(), base()),
            Err(Error::Denied)
        );
        let other = ActorId::new(9).unwrap();
        for denied in [
            reader,
            revoked,
            Access {
                now: grant.expires_at,
                ..live
            },
            Access {
                current_generation: Generation(9),
                ..live
            },
            Access {
                actor: other,
                ..live
            },
            Access {
                actor: other,
                grant: Some(Grant {
                    actor: other,
                    ..grant
                }),
                ..live
            },
        ] {
            assert_eq!(history.restore(denied, pin, source()), Err(Error::Denied));
        }
        assert_eq!(history.timeline(live).unwrap().len(), 2);
        assert!(matches!(
            history.restore(live, pin, source()),
            Ok(RestoreOutcome::Published(_))
        ));
    }

    #[test]
    fn scope_is_checked_on_load_read_both_diff_sides_and_publish() {
        let mut history = history();
        let live = access();
        let doc = scope().document;
        let pin = history.pin_diff(live, source(), base()).unwrap();
        for foreign in [
            Scope {
                tenant_id: 2,
                ..scope()
            },
            Scope {
                document: DocumentId {
                    space_id: SpaceId::new(10).unwrap(),
                    ..doc
                },
                ..scope()
            },
            Scope {
                document: DocumentId {
                    node_id: NodeId::new(10).unwrap(),
                    ..doc
                },
                ..scope()
            },
            Scope {
                document: DocumentId {
                    epoch: Generation(10),
                    ..doc
                },
                ..scope()
            },
        ] {
            let mut target = source();
            target.version.scope = foreign;
            let mut row = edit(1, b"old");
            row.version = target.version;
            assert!(matches!(
                History::load(scope(), vec![row]),
                Err(Error::WrongScope)
            ));
            let wrong = Access {
                scope: foreign,
                ..live
            };
            assert_eq!(history.timeline(wrong), Err(Error::WrongScope));
            assert_eq!(
                history.pin_diff(live, target, base()),
                Err(Error::WrongScope)
            );
            assert_eq!(
                history.pin_diff(live, base(), target),
                Err(Error::WrongScope)
            );
            assert_eq!(history.restore(live, pin, target), Err(Error::WrongScope));
            let grant = Grant {
                scope: foreign,
                ..live.grant.unwrap()
            };
            let wrong_grant = Access {
                grant: Some(grant),
                ..live
            };
            assert_eq!(
                history.restore(wrong_grant, pin, source()),
                Err(Error::Denied)
            );
        }
        assert_eq!(history.timeline(live).unwrap().len(), 2);
    }

    #[test]
    fn deleted_or_missing_content_cannot_be_pinned_or_published() {
        let live = access();
        let mut history = history();
        let pin = history.pin_diff(live, source(), base()).unwrap();
        let missing = Snapshot {
            bytes: None,
            ..source()
        };
        assert_eq!(history.restore(live, pin, missing), Err(Error::Unavailable));
        let deleted = Access {
            deleted: true,
            ..live
        };
        assert_eq!(
            history.restore(deleted, pin, source()),
            Err(Error::Unavailable)
        );
        let mut tombstone = edit(1, b"old");
        tombstone.deleted = true;
        let mut latest = History::load(scope(), vec![tombstone, edit(3, b"new")]).unwrap();
        assert_eq!(
            latest.pin_diff(live, source(), base()),
            Err(Error::Unavailable)
        );
        assert_eq!(latest.restore(live, pin, source()), Err(Error::Unavailable));
        assert_eq!(latest.timeline(live).unwrap().len(), 2);
    }

    #[test]
    fn both_digests_are_pinned_and_restore_rehashes_the_live_source() {
        let live = access();
        let mut history = history();
        let pin = history.pin_diff(live, source(), base()).unwrap();
        let corrupt = Snapshot {
            bytes: Some(b"bad"),
            ..source()
        };
        assert_eq!(
            history.pin_diff(live, corrupt, base()),
            Err(Error::Integrity)
        );
        assert_eq!(
            history.pin_diff(live, base(), corrupt),
            Err(Error::Integrity)
        );
        assert_eq!(history.restore(live, pin, corrupt), Err(Error::Integrity));
        assert_eq!(history.restore(live, pin, base()), Err(Error::Integrity));
        let mut latest = History::load(scope(), vec![edit(1, b"old"), edit(3, b"bad")]).unwrap();
        assert_eq!(latest.restore(live, pin, source()), Err(Error::Integrity));
        assert_eq!(latest.timeline(live).unwrap().len(), 2);
    }

    #[test]
    fn invalid_timeline_and_overflow_fail_closed() {
        let first = edit(1, b"old");
        let mut dangling = edit(3, b"old");
        dangling.restored_from = Some(2);
        for entries in [
            vec![],
            vec![edit(0, b"zero")],
            vec![first, first],
            vec![edit(2, b"new"), first],
            vec![first, dangling],
        ] {
            assert!(matches!(
                History::load(scope(), entries),
                Err(Error::InvalidHistory)
            ));
        }
        let last = edit(u64::MAX, b"new");
        let mut history = History::load(scope(), vec![first, last]).unwrap();
        let base = Snapshot {
            version: last.version,
            ..base()
        };
        let pin = history.pin_diff(access(), source(), base).unwrap();
        assert_eq!(
            history.restore(access(), pin, source()),
            Err(Error::RevisionOverflow)
        );
        assert_eq!(history.timeline(access()).unwrap(), &[first, last]);
    }
}
