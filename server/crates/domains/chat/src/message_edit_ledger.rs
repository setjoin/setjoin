//! Append-only in-memory history for one locally authored text message.
//! Revisions are message-local, independent of channel replay sequences.
//! The caller supplies fresh server decisions and Unix seconds, never request
//! identity or grants. Durable writes, case scope, feature gates and auditing
//! remain with the existing Chat and compliance transactions.
#![forbid(unsafe_code)]

use crate::retention_purge_plan::Holds;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};

pub const MAX_BODY_BYTES: usize = 65_536;
pub const MAX_EDIT_WINDOW_SECS: i64 = 86_400;
/// Includes creation and a reserved terminal deletion. At most 63 bodies.
pub const MAX_REVISIONS: u32 = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageKey {
    pub channel_id: i64,
    pub message_id: i64,
}

/// Effective access after membership, guest history floor and archive checks.
/// Only a current owner or channel admin can moderate. This confers no access
/// to compliance history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Denied,
    ReadOnly,
    Member,
    Moderator,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemberAccess {
    target: MessageKey,
    actor_id: i64,
    access: Access,
}

impl MemberAccess {
    /// Bind a fresh access decision for this message to the verified user.
    pub fn for_user(user: &UserPrincipal, target: MessageKey, access: Access) -> Self {
        Self {
            target,
            actor_id: user.user().get(),
            access,
        }
    }
}

/// Both scopes must be supplied, including inherited organization holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HoldSnapshot {
    pub conversation: Holds,
    pub message: Holds,
}

pub enum Change<'a> {
    Edit(&'a str),
    Delete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Created,
    Edited,
    Deleted,
}

/// Redacted administrative record. No body, excerpt, length or digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Revision {
    pub target: MessageKey,
    pub number: u32,
    pub action: Action,
    pub actor_id: i64,
    pub at_secs: i64,
    pub holds: HoldSnapshot,
}

pub enum MemberView<'a> {
    Live { revision: u32, body: &'a str },
    Tombstone { revision: u32 },
}

/// Content-bearing types intentionally do not implement Debug.
pub struct Evidence<'a> {
    pub revision: Revision,
    /// For a deletion this is the exact last live body.
    pub body: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LedgerError {
    InvalidMessage,
    InvalidWindow,
    InvalidTime,
    InvalidBody,
    AccessDenied,
    RevisionConflict,
    WindowClosed,
    RevisionLimit,
    AllocationFailed,
}

struct Version {
    revision: Revision,
    body: String,
}

/// Every edit appends a new body. Deletion adds only a marker, even without
/// a hold. A later hold therefore covers earlier edits too. There is no
/// eviction, in-place redaction, hold release or purge operation here.
pub struct MessageEditLedger {
    target: MessageKey,
    author_id: i64,
    edit_deadline_secs: i64,
    versions: Vec<Version>,
    deletion: Option<Revision>,
}

impl MessageEditLedger {
    /// The edit window is half-open and anchored to creation. Zero disables
    /// edits. Deletion is independent of the edit deadline.
    pub fn new(
        target: MessageKey,
        author_id: i64,
        created_at_secs: i64,
        body: &str,
        edit_window_secs: i64,
        holds: HoldSnapshot,
    ) -> Result<Self, LedgerError> {
        if target.channel_id <= 0 || target.message_id <= 0 || author_id <= 0 {
            return Err(LedgerError::InvalidMessage);
        }
        if created_at_secs < 0 {
            return Err(LedgerError::InvalidTime);
        }
        if !(0..=MAX_EDIT_WINDOW_SECS).contains(&edit_window_secs) {
            return Err(LedgerError::InvalidWindow);
        }
        let edit_deadline_secs = created_at_secs
            .checked_add(edit_window_secs)
            .ok_or(LedgerError::InvalidTime)?;
        let mut ledger = Self {
            target,
            author_id,
            edit_deadline_secs,
            versions: Vec::new(),
            deletion: None,
        };
        ledger.append(
            Revision {
                target,
                number: 1,
                action: Action::Created,
                actor_id: author_id,
                at_secs: created_at_secs,
                holds,
            },
            body,
        )?;
        Ok(ledger)
    }

    fn append(&mut self, revision: Revision, body: &str) -> Result<(), LedgerError> {
        if revision.number >= MAX_REVISIONS {
            return Err(LedgerError::RevisionLimit);
        }
        if body.len() > MAX_BODY_BYTES || body.trim().is_empty() || body.contains('\0') {
            return Err(LedgerError::InvalidBody);
        }
        let mut stored = String::new();
        stored
            .try_reserve_exact(body.len())
            .map_err(|_| LedgerError::AllocationFailed)?;
        stored.push_str(body);
        self.versions
            .try_reserve(1)
            .map_err(|_| LedgerError::AllocationFailed)?;
        self.versions.push(Version {
            revision,
            body: stored,
        });
        Ok(())
    }

    fn visible_version(&self, member: MemberAccess) -> Result<&Version, LedgerError> {
        if member.target != self.target || member.actor_id <= 0 || member.access == Access::Denied {
            return Err(LedgerError::AccessDenied);
        }
        self.versions.last().ok_or(LedgerError::InvalidMessage)
    }

    pub fn member_view(&self, member: MemberAccess) -> Result<MemberView<'_>, LedgerError> {
        let latest = self.visible_version(member)?;
        Ok(match self.deletion {
            Some(marker) => MemberView::Tombstone {
                revision: marker.number,
            },
            None => MemberView::Live {
                revision: latest.revision.number,
                body: &latest.body,
            },
        })
    }

    /// Compare against the current revision before appending. Never disclose
    /// revision or timing conflicts to a denied writer or reopen a tombstone.
    pub fn apply(
        &mut self,
        member: MemberAccess,
        expected_revision: u32,
        now_secs: i64,
        holds: HoldSnapshot,
        change: Change<'_>,
    ) -> Result<u32, LedgerError> {
        let current = self.visible_version(member)?.revision;
        let moderating = member.access == Access::Moderator && matches!(change, Change::Delete);
        if !matches!(member.access, Access::Member | Access::Moderator)
            || self.deletion.is_some()
            || (member.actor_id != self.author_id && !moderating)
        {
            return Err(LedgerError::AccessDenied);
        }
        if expected_revision != current.number {
            return Err(LedgerError::RevisionConflict);
        }
        if now_secs < current.at_secs {
            return Err(LedgerError::InvalidTime);
        }
        let number = current
            .number
            .checked_add(1)
            .filter(|&n| n <= MAX_REVISIONS)
            .ok_or(LedgerError::RevisionLimit)?;
        let record = |action| Revision {
            target: self.target,
            number,
            action,
            actor_id: member.actor_id,
            at_secs: now_secs,
            holds,
        };
        match change {
            Change::Edit(body) => {
                if now_secs >= self.edit_deadline_secs {
                    return Err(LedgerError::WindowClosed);
                }
                self.append(record(Action::Edited), body)?;
            }
            Change::Delete => self.deletion = Some(record(Action::Deleted)),
        }
        Ok(number)
    }

    /// Require a fresh unrestricted compliance grant for metadata alone.
    pub fn admin_history<'a>(
        &'a self,
        admin: &'a AdminPrincipal,
    ) -> Result<impl Iterator<Item = Revision> + 'a, LedgerError> {
        self.redacted_history(|required| admin.require_global_permission(required).is_ok())
    }

    fn redacted_history(
        &self,
        has_global: impl FnOnce(&[&str]) -> bool,
    ) -> Result<impl Iterator<Item = Revision> + '_, LedgerError> {
        if !has_global(&[crate::VIEW, crate::MANAGE]) {
            return Err(LedgerError::AccessDenied);
        }
        Ok(self
            .versions
            .iter()
            .map(|v| v.revision)
            .chain(self.deletion))
    }

    /// Only for a case-authorized, audited eDiscovery read. Neither channel
    /// moderation nor the compliance console grants access to message text.
    pub fn ediscovery<'a>(
        &'a self,
        admin: &'a AdminPrincipal,
    ) -> Result<impl Iterator<Item = Evidence<'a>>, LedgerError> {
        self.evidence(|required| admin.require_global_permission(required).is_ok())
    }

    fn evidence(
        &self,
        has_global: impl FnOnce(&[&str]) -> bool,
    ) -> Result<impl Iterator<Item = Evidence<'_>>, LedgerError> {
        if !has_global(&["chat.ediscovery"]) {
            return Err(LedgerError::AccessDenied);
        }
        let deletion = self
            .deletion
            .zip(self.versions.last())
            .map(|(revision, v)| Evidence {
                revision,
                body: &v.body,
            });
        Ok(self
            .versions
            .iter()
            .map(|v| Evidence {
                revision: v.revision,
                body: &v.body,
            })
            .chain(deletion))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: MessageKey = MessageKey {
        channel_id: 7,
        message_id: 11,
    };
    const AUTHOR: MemberAccess = MemberAccess {
        target: TARGET,
        actor_id: 42,
        access: Access::Member,
    };
    const MODERATOR: MemberAccess = MemberAccess {
        actor_id: 43,
        access: Access::Moderator,
        ..AUTHOR
    };
    const CLEAR: Holds = Holds {
        legal: false,
        litigation: false,
    };
    const FREE: HoldSnapshot = HoldSnapshot {
        conversation: CLEAR,
        message: CLEAR,
    };

    fn ledger() -> Result<MessageEditLedger, LedgerError> {
        MessageEditLedger::new(TARGET, AUTHOR.actor_id, 100, " original ", 60, FREE)
    }

    fn discovery(required: &[&str]) -> bool {
        required.contains(&"chat.ediscovery")
    }

    #[test]
    fn held_edits_and_moderated_deletion_preserve_every_body() -> Result<(), LedgerError> {
        for holds in [
            Holds {
                legal: true,
                ..CLEAR
            },
            Holds {
                litigation: true,
                ..CLEAR
            },
            Holds {
                legal: true,
                litigation: true,
            },
        ] {
            for held in [
                HoldSnapshot {
                    conversation: holds,
                    ..FREE
                },
                HoldSnapshot {
                    message: holds,
                    ..FREE
                },
            ] {
                let mut log = ledger()?;
                assert_eq!(log.apply(AUTHOR, 1, 101, FREE, Change::Edit("first"))?, 2);
                assert_eq!(log.apply(AUTHOR, 2, 101, held, Change::Edit("last"))?, 3);
                assert!(matches!(
                    log.member_view(MODERATOR)?,
                    MemberView::Live {
                        revision: 3,
                        body: "last"
                    }
                ));
                assert_eq!(log.apply(MODERATOR, 3, 200, held, Change::Delete)?, 4);
                for actor in [AUTHOR, MODERATOR] {
                    assert!(matches!(
                        log.member_view(actor)?,
                        MemberView::Tombstone { revision: 4 }
                    ));
                }
                for change in [Change::Edit("restore"), Change::Delete] {
                    assert_eq!(
                        log.apply(AUTHOR, 4, 201, FREE, change),
                        Err(LedgerError::AccessDenied)
                    );
                }
                let evidence: Vec<_> = log
                    .evidence(discovery)?
                    .map(|e| {
                        (
                            e.revision.number,
                            e.revision.action,
                            e.revision.actor_id,
                            e.revision.holds,
                            e.body,
                        )
                    })
                    .collect();
                assert_eq!(
                    evidence,
                    [
                        (1, Action::Created, 42, FREE, " original "),
                        (2, Action::Edited, 42, FREE, "first"),
                        (3, Action::Edited, 42, held, "last"),
                        (4, Action::Deleted, 43, held, "last"),
                    ]
                );
            }
        }
        Ok(())
    }

    #[test]
    fn history_requires_distinct_fresh_grants_and_redacts_content() -> Result<(), LedgerError> {
        let mut log = ledger()?;
        log.apply(AUTHOR, 1, 101, FREE, Change::Edit("confidential"))?;
        log.apply(AUTHOR, 2, 102, FREE, Change::Delete)?;
        for grant in [crate::VIEW, crate::MANAGE] {
            let allows = |required: &[&str]| required.contains(&grant);
            let rows: Vec<Revision> = log.redacted_history(allows)?.collect();
            assert_eq!(rows.len(), 3);
            assert!(rows.iter().all(|r| r.target == TARGET));
            assert_eq!(rows.last().map(|r| r.action), Some(Action::Deleted));
            let printed = format!("{rows:?}");
            assert!(!printed.contains("original") && !printed.contains("confidential"));
            assert!(matches!(
                log.evidence(allows),
                Err(LedgerError::AccessDenied)
            ));
        }
        assert!(matches!(
            log.redacted_history(discovery),
            Err(LedgerError::AccessDenied)
        ));
        assert_eq!(
            log.evidence(discovery)?.last().map(|row| row.body),
            Some("confidential")
        );
        assert!(matches!(
            log.evidence(|_| false),
            Err(LedgerError::AccessDenied)
        ));
        assert!(matches!(
            log.redacted_history(|_| false),
            Err(LedgerError::AccessDenied)
        ));
        Ok(())
    }

    #[test]
    fn target_membership_and_writer_checks_precede_revision_checks() -> Result<(), LedgerError> {
        let mut log = ledger()?;
        for member in [
            MemberAccess {
                actor_id: 0,
                ..AUTHOR
            },
            MemberAccess {
                access: Access::Denied,
                ..AUTHOR
            },
            MemberAccess {
                target: MessageKey {
                    channel_id: 8,
                    ..TARGET
                },
                ..MODERATOR
            },
            MemberAccess {
                target: MessageKey {
                    message_id: 12,
                    ..TARGET
                },
                ..AUTHOR
            },
        ] {
            assert!(matches!(
                log.member_view(member),
                Err(LedgerError::AccessDenied)
            ));
            assert_eq!(
                log.apply(member, 0, 99, FREE, Change::Delete),
                Err(LedgerError::AccessDenied)
            );
        }
        for member in [
            MemberAccess {
                access: Access::ReadOnly,
                ..AUTHOR
            },
            MemberAccess {
                actor_id: 44,
                ..AUTHOR
            },
        ] {
            for change in [Change::Edit("replace"), Change::Delete] {
                assert_eq!(
                    log.apply(member, 1, 101, FREE, change),
                    Err(LedgerError::AccessDenied)
                );
            }
        }
        assert_eq!(
            log.apply(MODERATOR, 1, 101, FREE, Change::Edit("replace")),
            Err(LedgerError::AccessDenied)
        );
        assert!(matches!(
            log.member_view(AUTHOR)?,
            MemberView::Live {
                revision: 1,
                body: " original "
            }
        ));
        Ok(())
    }

    #[test]
    fn conflicts_and_clock_regression_do_not_extend_or_mutate_history() -> Result<(), LedgerError> {
        let mut log = ledger()?;
        assert_eq!(log.apply(AUTHOR, 1, 159, FREE, Change::Edit("new"))?, 2);
        for expected in [0, 1, 3, u32::MAX] {
            for change in [Change::Edit("stale"), Change::Delete] {
                assert_eq!(
                    log.apply(AUTHOR, expected, 159, FREE, change),
                    Err(LedgerError::RevisionConflict)
                );
            }
        }
        for change in [Change::Edit("earlier"), Change::Delete] {
            assert_eq!(
                log.apply(AUTHOR, 2, 158, FREE, change),
                Err(LedgerError::InvalidTime)
            );
        }
        assert_eq!(
            log.apply(AUTHOR, 2, 160, FREE, Change::Edit("late")),
            Err(LedgerError::WindowClosed)
        );
        assert_eq!(log.apply(AUTHOR, 2, 160, FREE, Change::Delete)?, 3);
        assert_eq!(
            log.evidence(discovery)?
                .map(|e| e.revision.at_secs)
                .collect::<Vec<_>>(),
            [100, 159, 160]
        );
        Ok(())
    }

    #[test]
    fn invalid_identity_window_and_deadline_fail_closed() -> Result<(), LedgerError> {
        let new = |key, author, start, window| {
            MessageEditLedger::new(key, author, start, "body", window, FREE)
        };
        for (key, author) in [
            (
                MessageKey {
                    channel_id: 0,
                    ..TARGET
                },
                42,
            ),
            (
                MessageKey {
                    message_id: -1,
                    ..TARGET
                },
                42,
            ),
            (TARGET, 0),
        ] {
            assert!(matches!(
                new(key, author, 0, 10),
                Err(LedgerError::InvalidMessage)
            ));
        }
        for window in [-1, MAX_EDIT_WINDOW_SECS + 1, i64::MAX] {
            assert!(matches!(
                new(TARGET, 42, 0, window),
                Err(LedgerError::InvalidWindow)
            ));
        }
        for start in [-1, i64::MAX] {
            assert!(matches!(
                new(TARGET, 42, start, 1),
                Err(LedgerError::InvalidTime)
            ));
        }
        let mut disabled = new(TARGET, 42, 0, 0)?;
        assert_eq!(
            disabled.apply(AUTHOR, 1, 0, FREE, Change::Edit("new")),
            Err(LedgerError::WindowClosed)
        );
        assert_eq!(disabled.apply(AUTHOR, 1, 0, FREE, Change::Delete)?, 2);
        Ok(())
    }

    #[test]
    fn bound_utf8_before_copying_and_preserve_exact_text() -> Result<(), LedgerError> {
        let full = "é".repeat(MAX_BODY_BYTES / 2);
        let mut log = MessageEditLedger::new(TARGET, 42, 0, &full, MAX_EDIT_WINDOW_SECS, FREE)?;
        let over = format!("{full}a");
        for invalid in ["", " \n\t", "a\0b", &over] {
            assert!(matches!(
                MessageEditLedger::new(TARGET, 42, 0, invalid, 1, FREE),
                Err(LedgerError::InvalidBody)
            ));
            assert_eq!(
                log.apply(AUTHOR, 1, 1, FREE, Change::Edit(invalid)),
                Err(LedgerError::InvalidBody)
            );
        }
        assert_eq!(log.apply(AUTHOR, 1, 1, FREE, Change::Edit(&full))?, 2);
        assert!(log.evidence(discovery)?.all(|row| row.body == full));
        Ok(())
    }

    #[test]
    fn full_history_reserves_a_tombstone_and_never_evicts_evidence() -> Result<(), LedgerError> {
        let held = HoldSnapshot {
            message: Holds {
                legal: true,
                ..CLEAR
            },
            ..FREE
        };
        let mut log = ledger()?;
        let mut head = 1;
        for next in 2..MAX_REVISIONS {
            head = log.apply(AUTHOR, head, 101, held, Change::Edit("new"))?;
            assert_eq!(head, next);
        }
        assert_eq!(
            log.apply(AUTHOR, head, 101, FREE, Change::Edit("excess")),
            Err(LedgerError::RevisionLimit)
        );
        assert_eq!(
            log.apply(AUTHOR, head, 101, FREE, Change::Delete)?,
            MAX_REVISIONS
        );
        let mut rows = log.evidence(discovery)?;
        assert_eq!(rows.next().map(|e| e.body), Some(" original "));
        assert!(rows.map(|e| e.revision.number).eq(2..=MAX_REVISIONS));
        Ok(())
    }
}
