//! RFC 5465 guard for one authenticated session and mailbox. The host expands
//! filters into bounded, exact folder keys and resolves ACLs from the same
//! committed snapshot as the data to emit. Never use a name as authority.
//! Serialize SET, revocation and delivery. Check each output at dispatch time,
//! including queued changes, and discard queued work on subscription changes.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::evaluate;
use crate::idle_notify::{EventKind, EventMask, FolderKey, MAX_PENDING};
use crate::shared_namespace::{Grant, Permission};
use std::collections::BTreeMap;

/// Even a full subscription must fit the per-session summary planner.
pub const MAX_WATCHED_MAILBOXES: usize = MAX_PENDING;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Folder {
    pub tenant_id: i64,
    pub key: FolderKey,
}

/// One effective mask per folder after resolving overlapping filters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Watch {
    pub folder: Folder,
    pub events: EventMask,
}

/// Host-supplied grant for the exact authenticated recipient and folder.
/// Return None for absent, ambiguous or unavailable ACLs.
pub struct Acl<'a> {
    pub folder: Folder,
    pub grant: Grant<'a>,
    pub negative_rights: &'a str,
}

fn readable(folder: Folder, acl: Option<Acl<'_>>) -> bool {
    let Some(acl) = acl.filter(|acl| acl.folder == folder) else {
        return false;
    };
    let rights = evaluate(acl.grant, acl.negative_rights);
    rights.allows(Permission::Lookup) && rights.allows(Permission::Read)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Notification {
    /// Initial NOTIFY SET STATUS summary for a non-selected folder.
    Status,
    Change(EventKind),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidCapacity,
    TooManyMailboxes,
    InvalidEvents,
    /// Never disclose which folder was missing, foreign or inaccessible.
    AccessDenied,
}

fn valid_events(events: EventMask) -> bool {
    use EventKind::*;
    // MessageNew and MessageExpunge travel together. FlagChange also
    // requires that pair. This guard supports no other message extensions.
    let messages = events.contains(MessageNew);
    messages == events.contains(MessageExpunge)
        && (messages || !events.contains(FlagChange))
        && (messages || events.contains(MailboxName))
        && !events.contains(AnnotationChange)
        && !events.contains(SubscriptionChange)
}

struct Subscription {
    events: EventMask,
    status_pending: bool,
}

/// Stores only tag IDs and delivery preferences within a fixed scope.
/// Drop the guard on disconnect or session revocation.
pub struct Guard {
    tenant_id: i64,
    user_id: i64,
    mailbox_id: i64,
    capacity: usize,
    watches: BTreeMap<i64, Subscription>,
}

impl Guard {
    pub fn new(
        tenant_id: i64,
        user_id: i64,
        mailbox_id: i64,
        capacity: usize,
    ) -> Result<Self, Error> {
        if tenant_id <= 0 || user_id <= 0 || mailbox_id <= 0 {
            return Err(Error::InvalidScope);
        }
        if !(1..=MAX_WATCHED_MAILBOXES).contains(&capacity) {
            return Err(Error::InvalidCapacity);
        }
        Ok(Self {
            tenant_id,
            user_id,
            mailbox_id,
            capacity,
            watches: BTreeMap::new(),
        })
    }

    fn in_scope(&self, folder: Folder) -> bool {
        folder.tenant_id == self.tenant_id
            && folder.key.user_id == self.user_id
            && folder.key.mailbox_id == self.mailbox_id
            && folder.key.tag_id > 0
    }

    /// Replace the entire set only after validation. Charge all requested
    /// entries before lookup so the limit cannot reveal folder visibility.
    /// A failed SET installs no prefix. Observed revocations still take effect.
    pub fn set<'a>(
        &mut self,
        watches: &[Watch],
        status: bool,
        mut acl_for: impl FnMut(Folder) -> Option<Acl<'a>>,
    ) -> Result<(), Error> {
        if watches.len() > self.capacity {
            return Err(Error::TooManyMailboxes);
        }
        if watches.is_empty() || watches.iter().any(|watch| !valid_events(watch.events)) {
            return Err(Error::InvalidEvents);
        }
        let mut next = BTreeMap::new();
        for &Watch { folder, events } in watches {
            if !self.in_scope(folder) {
                return Err(Error::AccessDenied);
            }
            if !readable(folder, acl_for(folder)) {
                self.revoke(folder);
                return Err(Error::AccessDenied);
            }
            let subscription = Subscription {
                events,
                status_pending: status && events.contains(EventKind::MessageNew),
            };
            if next.insert(folder.key.tag_id, subscription).is_some() {
                return Err(Error::AccessDenied);
            }
        }
        self.watches = next;
        Ok(())
    }

    /// Check immediately before emitting a response. The host handles
    /// selection-specific framing and skips initial STATUS for the selection.
    /// All denials are silent. Losing either right cancels the whole watch,
    /// including any initial STATUS, until an explicit new SET.
    #[must_use]
    pub fn authorize<'a>(
        &mut self,
        folder: Folder,
        notification: Notification,
        acl_for: impl FnOnce(Folder) -> Option<Acl<'a>>,
    ) -> bool {
        if !self.in_scope(folder) {
            return false;
        }
        let Some(watch) = self.watches.get_mut(&folder.key.tag_id) else {
            return false;
        };
        if !readable(folder, acl_for(folder)) {
            self.revoke(folder);
            return false;
        }
        match notification {
            Notification::Status => std::mem::take(&mut watch.status_pending),
            Notification::Change(event) => watch.events.contains(event),
        }
    }

    /// Process ACL invalidations even when no message event is pending.
    pub fn revoke(&mut self, folder: Folder) {
        if self.in_scope(folder) {
            self.watches.remove(&folder.key.tag_id);
        }
    }

    /// NOTIFY NONE discards all watches and pending summaries.
    pub fn clear(&mut self) {
        self.watches.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::{EventKind::*, Notification::*, *};
    use crate::acl_rights_matrix::DelegateRole;
    use crate::shared_namespace::Permission::{Administer, Lookup, Read};

    const INBOX: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 3,
            tag_id: 4,
        },
    };
    const TEAM: Folder = Folder {
        key: FolderKey {
            tag_id: 5,
            ..INBOX.key
        },
        ..INBOX
    };
    const MESSAGES: &[EventKind] = &[MessageNew, MessageExpunge];
    const EVENTS: &[EventKind] = &[MessageNew, MessageExpunge, FlagChange, MailboxName];
    const OUTPUTS: &[Notification] = &[
        Status,
        Change(MessageNew),
        Change(MessageExpunge),
        Change(FlagChange),
        Change(MailboxName),
    ];

    fn watch(folder: Folder, events: &[EventKind]) -> Watch {
        Watch {
            folder,
            events: EventMask::new(events),
        }
    }

    fn reader(folder: Folder) -> Option<Acl<'static>> {
        Some(Acl {
            folder,
            grant: DelegateRole::Reviewer.grant(),
            negative_rights: "",
        })
    }

    fn unexpected_lookup(_: Folder) -> Option<Acl<'static>> {
        panic!("unexpected ACL lookup")
    }

    #[test]
    fn scope_and_cap_are_bounded_before_lookups() -> Result<(), Error> {
        for (tenant, user, mailbox) in [(0, 2, 3), (1, -1, 3), (1, 2, 0)] {
            assert!(matches!(
                Guard::new(tenant, user, mailbox, 1),
                Err(Error::InvalidScope)
            ));
        }
        for capacity in [0, MAX_WATCHED_MAILBOXES + 1, usize::MAX] {
            assert!(matches!(
                Guard::new(1, 2, 3, capacity),
                Err(Error::InvalidCapacity)
            ));
        }
        let mut guard = Guard::new(1, 2, 3, 1)?;
        let inbox = watch(INBOX, EVENTS);
        guard.set(&[inbox], true, reader)?;
        for second in [inbox, watch(TEAM, MESSAGES)] {
            assert_eq!(
                guard.set(&[inbox, second], true, unexpected_lookup),
                Err(Error::TooManyMailboxes)
            );
        }
        assert!(guard.authorize(INBOX, Status, reader));
        Ok(())
    }

    #[test]
    fn validates_event_dependencies_before_installing_any_watch() -> Result<(), Error> {
        let mut guard = Guard::new(1, 2, 3, MAX_WATCHED_MAILBOXES)?;
        assert_eq!(
            guard.set(&[], false, unexpected_lookup),
            Err(Error::InvalidEvents)
        );
        let invalid: &[&[EventKind]] = &[
            &[],
            &[MessageNew],
            &[MessageExpunge],
            &[FlagChange],
            &[FlagChange, MailboxName],
            &[MessageNew, MessageExpunge, AnnotationChange],
            &[MailboxName, SubscriptionChange],
        ];
        for &events in invalid {
            assert_eq!(
                guard.set(
                    &[watch(INBOX, MESSAGES), watch(TEAM, events)],
                    false,
                    unexpected_lookup
                ),
                Err(Error::InvalidEvents)
            );
        }
        assert!(!guard.authorize(INBOX, Change(MessageNew), unexpected_lookup));
        Ok(())
    }

    #[test]
    fn status_is_one_shot_and_masks_are_per_folder() -> Result<(), Error> {
        let mut guard = Guard::new(1, 2, 3, 2)?;
        guard.set(
            &[watch(INBOX, MESSAGES), watch(TEAM, &[MailboxName])],
            true,
            reader,
        )?;
        assert!(guard.authorize(INBOX, Status, reader));
        assert!(!guard.authorize(INBOX, Status, reader));
        assert!(!guard.authorize(TEAM, Status, reader));
        for &event in EVENTS {
            assert_eq!(
                guard.authorize(INBOX, Change(event), reader),
                MESSAGES.contains(&event)
            );
            assert_eq!(
                guard.authorize(TEAM, Change(event), reader),
                event == MailboxName
            );
        }
        guard.set(&[watch(TEAM, EVENTS)], false, reader)?;
        assert!(!guard.authorize(INBOX, Change(MessageNew), unexpected_lookup));
        assert!(!guard.authorize(TEAM, Status, reader));
        assert!(guard.authorize(TEAM, Change(FlagChange), reader));
        Ok(())
    }

    #[test]
    fn missing_denied_and_ambiguous_sets_share_one_error_and_install_no_prefix() -> Result<(), Error>
    {
        let mut guard = Guard::new(1, 2, 3, 2)?;
        let team = watch(TEAM, EVENTS);
        let inbox = watch(INBOX, EVENTS);
        let oversized = [Lookup, Read].repeat(6);
        for grant in [
            None,
            Some(Grant::Revoked),
            Some(Grant::Active(&[Lookup])),
            Some(Grant::Active(&[Read, Administer])),
            Some(Grant::Active(&oversized)),
        ] {
            assert_eq!(
                guard.set(&[inbox, team], true, |folder| {
                    if folder == INBOX {
                        return reader(folder);
                    }
                    Some(Acl {
                        folder,
                        grant: grant?,
                        negative_rights: "",
                    })
                }),
                Err(Error::AccessDenied)
            );
            assert!(!guard.authorize(INBOX, Status, unexpected_lookup));
            assert!(!guard.authorize(TEAM, Change(MailboxName), unexpected_lookup));
        }
        assert_eq!(
            guard.set(&[team, team], true, reader),
            Err(Error::AccessDenied)
        );
        assert_eq!(
            guard.set(&[team], true, |_| reader(INBOX)),
            Err(Error::AccessDenied)
        );
        Ok(())
    }

    #[test]
    fn colliding_tags_never_cross_scope_or_revoke_a_local_watch() -> Result<(), Error> {
        let mut guard = Guard::new(1, 2, 3, 1)?;
        guard.set(&[watch(INBOX, EVENTS)], true, reader)?;
        for foreign in [
            Folder {
                tenant_id: 9,
                ..INBOX
            },
            Folder {
                key: FolderKey {
                    user_id: 9,
                    ..INBOX.key
                },
                ..INBOX
            },
            Folder {
                key: FolderKey {
                    mailbox_id: 9,
                    ..INBOX.key
                },
                ..INBOX
            },
            Folder {
                key: FolderKey {
                    tag_id: 0,
                    ..INBOX.key
                },
                ..INBOX
            },
        ] {
            assert_eq!(
                guard.set(&[watch(foreign, EVENTS)], true, unexpected_lookup),
                Err(Error::AccessDenied)
            );
            for &output in OUTPUTS {
                assert!(!guard.authorize(foreign, output, unexpected_lookup));
            }
            guard.revoke(foreign);
        }
        for &output in OUTPUTS {
            assert!(guard.authorize(INBOX, output, reader));
        }
        Ok(())
    }

    #[test]
    fn every_delivery_rechecks_both_rights_and_tears_down_on_loss() -> Result<(), Error> {
        let mut guard = Guard::new(1, 2, 3, 1)?;
        for &output in OUTPUTS {
            for negative_rights in ["-l", "-r", "-invalid"] {
                guard.set(&[watch(INBOX, EVENTS)], true, reader)?;
                assert!(!guard.authorize(INBOX, output, |folder| Some(Acl {
                    folder,
                    grant: DelegateRole::Owner.grant(),
                    negative_rights,
                })));
                for &later in OUTPUTS {
                    assert!(!guard.authorize(INBOX, later, unexpected_lookup));
                }
            }
        }
        guard.set(&[watch(INBOX, EVENTS)], true, reader)?;
        assert!(!guard.authorize(INBOX, Status, |_| reader(TEAM)));
        assert!(!guard.authorize(INBOX, Status, unexpected_lookup));
        guard.set(&[watch(INBOX, EVENTS)], true, reader)?;
        assert!(!guard.authorize(INBOX, Change(MessageNew), |_| None));
        assert!(!guard.authorize(INBOX, Status, unexpected_lookup));
        Ok(())
    }

    #[test]
    fn revoke_and_none_discard_pending_status_without_restoring_stale_grants() -> Result<(), Error>
    {
        let mut guard = Guard::new(1, 2, 3, 2)?;
        let watches = [watch(INBOX, EVENTS), watch(TEAM, EVENTS)];
        guard.set(&watches, true, reader)?;
        guard.revoke(TEAM);
        guard.revoke(TEAM);
        assert!(!guard.authorize(TEAM, Status, unexpected_lookup));
        assert!(guard.authorize(INBOX, Change(FlagChange), reader));
        assert_eq!(
            guard.set(&[watch(INBOX, EVENTS)], true, |_| None),
            Err(Error::AccessDenied)
        );
        assert!(!guard.authorize(INBOX, Status, unexpected_lookup));
        guard.set(&watches, true, reader)?;
        guard.clear();
        for folder in [INBOX, TEAM] {
            for &output in OUTPUTS {
                assert!(!guard.authorize(folder, output, unexpected_lookup));
            }
        }
        Ok(())
    }
}
