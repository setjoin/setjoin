//! Preflight one Exchange retention tag against the complete proposed policy.
//! Resolve the policy, primary-store target, effective hold and archive from
//! live data. Only the tag ID is a selector. Recheck under lock before writing.
//! Assignment never authorizes a move, source removal or purge.
#![forbid(unsafe_code)]

use crate::archive_mailbox_policy::{ArchiveMailbox, Error as ArchiveError, FolderKind, Mailbox};
use crate::recoverable_items::Hold;
use std::collections::BTreeSet;

/// Local validation budget, including disabled tags and the proposed addition.
pub const MAX_POLICY_TAGS: usize = 256;
/// Exchange AgeLimitForRetention in whole days.
pub const MAX_RETENTION_DAYS: i64 = 24_855;

/// Resolve by well-known role, never by a folder's display name.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DefaultFolder {
    Inbox,
    SentItems,
    DeletedItems,
    Drafts,
    JunkEmail,
    Outbox,
    Calendar,
    Tasks,
    Notes,
    Journal,
    ConversationHistory,
    SyncIssues,
    RssSubscriptions,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TagKind {
    Personal,
    /// One default policy tag (DPT) across all actions.
    Default,
    /// One retention policy tag (RPT) per well-known folder.
    Rpt(DefaultFolder),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    DeleteAndAllowRecovery,
    PermanentlyDelete,
    MoveToArchive,
    MarkAsPastRetentionLimit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tag {
    pub id: i64,
    pub kind: TagKind,
    pub action: Action,
    /// None explicitly disables retention without vacating the policy slot.
    pub retention_days: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    Mailbox,
    Folder {
        kind: FolderKind,
        role: Option<DefaultFolder>,
    },
    /// Containing folder of an individually tagged item.
    Item(FolderKind),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidTagCount,
    InvalidTagId,
    DuplicateTagId,
    InvalidRetentionDays,
    ConflictingDefault,
    ConflictingFolder(DefaultFolder),
    ArchiveOnRpt,
    TagNotInPolicy,
    IncompatibleTarget,
    UnknownHold,
    Held,
    MissingArchive,
    Archive(ArchiveError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum Assignment {
    Disabled,
    Active(Action),
    /// The archive must preserve the hold and the original must stay in place.
    ArchiveCopyOnly,
}

/// Check the entire post-change set, even when the selected tag appears first.
pub fn validate_policy(tags: &[Tag]) -> Result<(), Error> {
    if tags.is_empty() || tags.len() > MAX_POLICY_TAGS {
        return Err(Error::InvalidTagCount);
    }
    let mut ids = BTreeSet::new();
    let mut folders = BTreeSet::new();
    let mut has_default = false;
    for tag in tags {
        if tag.id <= 0 {
            return Err(Error::InvalidTagId);
        }
        if !ids.insert(tag.id) {
            return Err(Error::DuplicateTagId);
        }
        if tag
            .retention_days
            .is_some_and(|days| !(1..=MAX_RETENTION_DAYS).contains(&days))
        {
            return Err(Error::InvalidRetentionDays);
        }
        match tag.kind {
            TagKind::Personal => {}
            TagKind::Default if has_default => return Err(Error::ConflictingDefault),
            TagKind::Default => has_default = true,
            TagKind::Rpt(folder) => {
                if tag.action == Action::MoveToArchive {
                    return Err(Error::ArchiveOnRpt);
                }
                if !folders.insert(folder) {
                    return Err(Error::ConflictingFolder(folder));
                }
            }
        }
    }
    Ok(())
}

impl TagKind {
    fn compatible(self, target: Target) -> bool {
        match (self, target) {
            (Self::Default, Target::Mailbox) => true,
            (Self::Personal, Target::Item(FolderKind::User | FolderKind::System)) => true,
            (
                Self::Personal,
                Target::Folder {
                    kind: FolderKind::User,
                    role: None,
                },
            ) => true,
            (
                Self::Rpt(expected),
                Target::Folder {
                    kind: FolderKind::System,
                    role: Some(actual),
                },
            ) => actual == expected,
            _ => false,
        }
    }
}

/// The complete policy resolved for one authorized primary mailbox.
pub struct Policy<'a> {
    pub mailbox: Mailbox,
    pub tags: &'a [Tag],
}

/// Resolve the selected ID only within the authorized mailbox's policy.
/// A missing hold lookup is distinct from an explicit `Some(Hold::None)`.
/// Archive checks establish availability only, without reserving space.
pub fn validate_assignment(
    primary: Mailbox,
    policy: Policy<'_>,
    tag_id: i64,
    target: Target,
    hold: Option<Hold>,
    archive: Option<&ArchiveMailbox>,
) -> Result<Assignment, Error> {
    if primary.tenant_id <= 0 || primary.mailbox_id <= 0 || policy.mailbox != primary {
        return Err(Error::InvalidScope);
    }
    validate_policy(policy.tags)?;
    let tag = policy
        .tags
        .iter()
        .find(|tag| tag.id == tag_id)
        .ok_or(Error::TagNotInPolicy)?;
    if !tag.kind.compatible(target) {
        return Err(Error::IncompatibleTarget);
    }
    let hold = hold.ok_or(Error::UnknownHold)?;
    if tag.retention_days.is_none() {
        return Ok(Assignment::Disabled);
    }
    match tag.action {
        Action::DeleteAndAllowRecovery | Action::PermanentlyDelete => match hold {
            Hold::Litigation | Hold::Discovery => Err(Error::Held),
            Hold::None => Ok(Assignment::Active(tag.action)),
        },
        Action::MarkAsPastRetentionLimit => Ok(Assignment::Active(tag.action)),
        Action::MoveToArchive => {
            let archive = archive.ok_or(Error::MissingArchive)?;
            // Require room for even the smallest write in confirmed capacity.
            // The eventual move must check the actual size and commit receipt.
            archive.plan_expansion(primary, 1).map_err(Error::Archive)?;
            if archive.archive_used_bytes >= archive.capacity_bytes {
                return Err(Error::Archive(ArchiveError::ArchiveFull));
            }
            match hold {
                Hold::Litigation | Hold::Discovery => Ok(Assignment::ArchiveCopyOnly),
                Hold::None => Ok(Assignment::Active(tag.action)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_mailbox_policy::{Binding, State};
    use crate::mailbox_quota::{MailboxQuotas, QuotaError, Thresholds};

    const PRIMARY: Mailbox = Mailbox {
        tenant_id: 1,
        mailbox_id: 2,
    };
    const CLEAR: Option<Hold> = Some(Hold::None);
    const USER: Target = Target::Folder {
        kind: FolderKind::User,
        role: None,
    };
    const INBOX: Target = Target::Folder {
        kind: FolderKind::System,
        role: Some(DefaultFolder::Inbox),
    };
    const PERSONAL: Tag = Tag {
        id: 1,
        kind: TagKind::Personal,
        action: Action::DeleteAndAllowRecovery,
        retention_days: Some(30),
    };
    const DEFAULT: Tag = Tag {
        id: 2,
        kind: TagKind::Default,
        ..PERSONAL
    };
    const RPT: Tag = Tag {
        id: 3,
        kind: TagKind::Rpt(DefaultFolder::Inbox),
        ..PERSONAL
    };
    const MOVE: Tag = Tag {
        action: Action::MoveToArchive,
        ..PERSONAL
    };

    fn assign(
        tag: Tag,
        target: Target,
        hold: Option<Hold>,
        archive: Option<&ArchiveMailbox>,
    ) -> Result<Assignment, Error> {
        let policy = Policy {
            mailbox: PRIMARY,
            tags: &[tag],
        };
        validate_assignment(PRIMARY, policy, tag.id, target, hold, archive)
    }

    fn active_archive() -> Result<ArchiveMailbox, QuotaError> {
        let limits = Thresholds::new(50, 100, 150)?;
        Ok(ArchiveMailbox {
            binding: Binding {
                primary: PRIMARY,
                archive: Mailbox {
                    mailbox_id: 3,
                    ..PRIMARY
                },
                generation: 1,
            },
            state: State::Active,
            quotas: MailboxQuotas {
                primary: limits,
                in_place_archive: limits,
                recoverable_items: limits,
            },
            primary_used_bytes: 20,
            archive_used_bytes: 99,
            capacity_bytes: 100,
            auto_expand: None,
        })
    }

    #[test]
    fn validates_the_whole_policy_before_resolving_a_member() {
        let check = |tags: &[Tag], id| {
            let policy = Policy {
                mailbox: PRIMARY,
                tags,
            };
            validate_assignment(PRIMARY, policy, id, USER, CLEAR, None)
        };
        let other = Tag { id: 4, ..PERSONAL };
        let tags = [DEFAULT, RPT, other, PERSONAL];
        assert_eq!(check(&tags, 1), Ok(Assignment::Active(PERSONAL.action)));
        assert_eq!(check(&tags, 5), Err(Error::TagNotInPolicy));
        assert_eq!(
            check(&[PERSONAL, Tag { id: 1, ..RPT }], 1),
            Err(Error::DuplicateTagId)
        );
        let disabled = Tag {
            id: 5,
            kind: TagKind::Default,
            retention_days: None,
            ..MOVE
        };
        let enabled = Tag { id: 5, ..DEFAULT };
        for [first, second] in [[DEFAULT, enabled], [DEFAULT, disabled], [disabled, DEFAULT]] {
            assert_eq!(
                check(&[PERSONAL, first, second], 1),
                Err(Error::ConflictingDefault)
            );
        }
    }

    #[test]
    fn rpt_slots_are_keyed_by_role_and_cannot_move_to_archive() {
        let sent = Tag {
            id: 4,
            kind: TagKind::Rpt(DefaultFolder::SentItems),
            ..RPT
        };
        assert_eq!(validate_policy(&[DEFAULT, RPT, sent]), Ok(()));
        let duplicate = Tag {
            id: 5,
            action: Action::PermanentlyDelete,
            retention_days: None,
            ..RPT
        };
        assert_eq!(
            validate_policy(&[RPT, sent, duplicate]),
            Err(Error::ConflictingFolder(DefaultFolder::Inbox))
        );
        let invalid = Tag {
            kind: RPT.kind,
            ..MOVE
        };
        assert_eq!(validate_policy(&[invalid]), Err(Error::ArchiveOnRpt));
    }

    #[test]
    fn only_compatible_primary_targets_accept_each_kind() {
        for (tag, target) in [
            (PERSONAL, USER),
            (PERSONAL, Target::Item(FolderKind::User)),
            (PERSONAL, Target::Item(FolderKind::System)),
            (DEFAULT, Target::Mailbox),
            (RPT, INBOX),
        ] {
            assert_eq!(
                assign(tag, target, CLEAR, None),
                Ok(Assignment::Active(tag.action))
            );
        }
        for (tag, target) in [
            (PERSONAL, INBOX),
            (PERSONAL, Target::Mailbox),
            (DEFAULT, USER),
            (DEFAULT, INBOX),
            (RPT, USER),
            (RPT, Target::Item(FolderKind::System)),
            (RPT, Target::Mailbox),
            (
                RPT,
                Target::Folder {
                    kind: FolderKind::System,
                    role: Some(DefaultFolder::Drafts),
                },
            ),
            (
                RPT,
                Target::Folder {
                    kind: FolderKind::User,
                    role: Some(DefaultFolder::Inbox),
                },
            ),
        ] {
            assert_eq!(
                assign(tag, target, CLEAR, None),
                Err(Error::IncompatibleTarget)
            );
        }
        for kind in [FolderKind::Search, FolderKind::RecoverableItems] {
            for target in [Target::Item(kind), Target::Folder { kind, role: None }] {
                assert_eq!(
                    assign(PERSONAL, target, CLEAR, None),
                    Err(Error::IncompatibleTarget)
                );
            }
        }
    }

    #[test]
    fn invalid_scopes_and_untrusted_tag_data_fail_closed() {
        for mailbox in [
            Mailbox {
                tenant_id: 2,
                ..PRIMARY
            },
            Mailbox {
                mailbox_id: 3,
                ..PRIMARY
            },
            Mailbox {
                mailbox_id: 0,
                ..PRIMARY
            },
        ] {
            let policy = Policy {
                mailbox,
                tags: &[PERSONAL],
            };
            assert_eq!(
                validate_assignment(PRIMARY, policy, 1, USER, CLEAR, None),
                Err(Error::InvalidScope)
            );
        }
        for id in [i64::MIN, 0] {
            assert_eq!(
                validate_policy(&[Tag { id, ..PERSONAL }]),
                Err(Error::InvalidTagId)
            );
        }
        for days in [-1, 0, MAX_RETENTION_DAYS + 1, i64::MAX] {
            let tag = Tag {
                retention_days: Some(days),
                ..PERSONAL
            };
            assert_eq!(validate_policy(&[tag]), Err(Error::InvalidRetentionDays));
        }
        for days in [1, MAX_RETENTION_DAYS] {
            let tag = Tag {
                retention_days: Some(days),
                ..PERSONAL
            };
            assert_eq!(validate_policy(&[tag]), Ok(()));
        }
    }

    #[test]
    fn cap_includes_disabled_tags_and_is_checked_before_scanning() {
        assert_eq!(validate_policy(&[]), Err(Error::InvalidTagCount));
        let mut tags: Vec<_> = (1_i64..)
            .take(MAX_POLICY_TAGS)
            .map(|id| Tag {
                id,
                retention_days: None,
                ..PERSONAL
            })
            .collect();
        assert_eq!(validate_policy(&tags), Ok(()));
        tags.push(PERSONAL);
        assert_eq!(validate_policy(&tags), Err(Error::InvalidTagCount));
    }

    #[test]
    fn neither_delete_action_can_override_a_hold_in_any_slot() {
        for (tag, target) in [(PERSONAL, USER), (DEFAULT, Target::Mailbox), (RPT, INBOX)] {
            for action in [Action::DeleteAndAllowRecovery, Action::PermanentlyDelete] {
                let tag = Tag { action, ..tag };
                assert_eq!(assign(tag, target, None, None), Err(Error::UnknownHold));
                for hold in [Hold::Litigation, Hold::Discovery] {
                    assert_eq!(assign(tag, target, Some(hold), None), Err(Error::Held));
                }
            }
        }
        let disabled = Tag {
            retention_days: None,
            ..PERSONAL
        };
        let mark = Tag {
            action: Action::MarkAsPastRetentionLimit,
            ..PERSONAL
        };
        let held = Some(Hold::Litigation);
        assert_eq!(assign(disabled, USER, held, None), Ok(Assignment::Disabled));
        assert_eq!(
            assign(mark, USER, held, None),
            Ok(Assignment::Active(mark.action))
        );
    }

    #[test]
    fn archive_eligibility_never_releases_a_held_source() -> Result<(), QuotaError> {
        let archive = active_archive()?;
        let default_move = Tag {
            action: Action::MoveToArchive,
            ..DEFAULT
        };
        for (tag, target) in [(MOVE, USER), (default_move, Target::Mailbox)] {
            assert_eq!(assign(tag, target, CLEAR, None), Err(Error::MissingArchive));
            assert_eq!(
                assign(tag, target, None, Some(&archive)),
                Err(Error::UnknownHold)
            );
            assert_eq!(
                assign(tag, target, CLEAR, Some(&archive)),
                Ok(Assignment::Active(Action::MoveToArchive))
            );
            for hold in [Hold::Litigation, Hold::Discovery] {
                assert_eq!(
                    assign(tag, target, Some(hold), Some(&archive)),
                    Ok(Assignment::ArchiveCopyOnly)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn archive_requires_live_binding_quota_and_confirmed_capacity() -> Result<(), QuotaError> {
        let check = |archive: ArchiveMailbox, expected| {
            assert_eq!(
                assign(MOVE, USER, CLEAR, Some(&archive)),
                Err(Error::Archive(expected))
            );
        };
        let mut archive = active_archive()?;
        for (state, expected) in [
            (State::Disabled, ArchiveError::Disabled),
            (State::Revoked, ArchiveError::Revoked),
            (State::Unprovisioned, ArchiveError::Unprovisioned),
        ] {
            check(
                ArchiveMailbox {
                    state,
                    archive_used_bytes: 0,
                    ..archive
                },
                expected,
            );
        }
        archive.binding.archive.tenant_id = 2;
        check(archive, ArchiveError::InvalidScope);
        archive = active_archive()?;
        archive.archive_used_bytes = archive.capacity_bytes;
        check(archive, ArchiveError::ArchiveFull);
        archive.capacity_bytes = 200;
        archive.archive_used_bytes = 149;
        check(archive, ArchiveError::ArchiveFull);
        archive.capacity_bytes = u64::MAX;
        archive.archive_used_bytes = u64::MAX;
        check(archive, ArchiveError::Overflow);
        Ok(())
    }
}
