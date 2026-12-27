//! Preflight a user or rule changing one Exchange MRM tag. Resolve the primary
//! from authorization and the entire target snapshot from live data. Only the
//! tenant-qualified tag selector may come from the request.
//!
//! Recheck under lock and audit with the write. This decision cannot release
//! protection, move a source or authorize disposition. All times are UTC Unix
//! seconds. Keep the original retention start across changes and retries.
#![forbid(unsafe_code)]

use crate::archive_mailbox_policy::{ArchiveMailbox, Mailbox};
use crate::recoverable_items::Hold;
use crate::retention_tag_assign::{
    self as assign, Action, Assignment, Policy, Tag, TagKind, Target,
};

const SECONDS_PER_DAY: i64 = 86_400;
// Last second of year 9999, matching the compliance lock planner.
const MAX_TIME: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    User,
    Rule,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub source: Source,
    pub tenant_id: i64,
    pub tag_id: i64,
}

#[derive(Clone, Copy)]
pub struct PolicyTag {
    pub tenant_id: i64,
    pub tag: Tag,
    pub enabled: bool,
    /// Exclusive assignment cutoff, independent of the item's MRM age.
    /// None means the catalog explicitly specifies no expiry.
    pub expires_at: Option<i64>,
}

/// Effective preservation deadline. Never translate failed reads to None.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Retention {
    Unknown,
    None,
    Until(i64),
    Indefinite,
}

pub struct Snapshot<'a> {
    pub mailbox: Mailbox,
    pub target: Target,
    /// Complete mailbox policy, including disabled and expired entries.
    pub tags: &'a [PolicyTag],
    pub retention_start: i64,
    /// Current effective retention including inherited periods, before holds.
    pub current: Retention,
    /// None means incomplete coverage. Only Some(Hold::None) confirms no hold.
    pub hold: Option<Hold>,
    /// Strictest applicable compliance lock, independent of the current tag.
    pub compliance_lock: Retention,
    pub archive: Option<&'a ArchiveMailbox>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidTime,
    UnknownRetention,
    AllocationFailed,
    Assignment(assign::Error),
    Disabled,
    Expired,
    HoldFloor,
    ComplianceFloor,
}

/// Fixed categories only, including on failure. No identifiers, item metadata,
/// timestamps, policy text or rule content enter the descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct AuditDescriptor {
    pub source: Source,
    pub decision: Result<Assignment, Denial>,
}

pub fn evaluate(
    primary: Mailbox,
    request: Request,
    live: &Snapshot<'_>,
    now: i64,
) -> AuditDescriptor {
    AuditDescriptor {
        source: request.source,
        decision: live.check(primary, request, now),
    }
}

impl Retention {
    fn validate(self) -> Result<(), Denial> {
        match self {
            Self::Unknown => Err(Denial::UnknownRetention),
            Self::Until(end) if !(1..=MAX_TIME).contains(&end) => Err(Denial::InvalidTime),
            _ => Ok(()),
        }
    }

    fn permits(self, action: Action, deadline: i64, now: i64) -> bool {
        match self {
            Self::Unknown | Self::Indefinite => false,
            Self::None => true,
            // An archive schedule cannot establish a preservation period.
            Self::Until(end) => end <= now || (action != Action::MoveToArchive && deadline >= end),
        }
    }
}

impl Snapshot<'_> {
    fn check(&self, primary: Mailbox, request: Request, now: i64) -> Result<Assignment, Denial> {
        if primary.tenant_id <= 0
            || primary.mailbox_id <= 0
            || self.mailbox != primary
            || request.tenant_id != primary.tenant_id
        {
            return Err(Denial::InvalidScope);
        }
        // Every supplied binding must belong to this snapshot. Only a move
        // requires the archive to be active and have room for a write.
        if let Some(archive) = self.archive {
            let binding = archive.binding;
            if binding.primary != primary
                || binding.archive.tenant_id != primary.tenant_id
                || binding.archive.mailbox_id <= 0
                || binding.archive == primary
                || binding.generation == 0
            {
                return Err(Denial::InvalidScope);
            }
        }
        if !(0..=MAX_TIME).contains(&now) || !(0..=now).contains(&self.retention_start) {
            return Err(Denial::InvalidTime);
        }
        self.current.validate()?;
        self.compliance_lock.validate()?;
        if !(1..=assign::MAX_POLICY_TAGS).contains(&self.tags.len()) {
            return Err(Denial::Assignment(assign::Error::InvalidTagCount));
        }

        // Project the same bounded catalog into the shared assignment checks.
        // Never filter out inactive entries or stop at the first matching ID.
        let mut tags = Vec::new();
        tags.try_reserve_exact(self.tags.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for entry in self.tags {
            if entry.tenant_id != primary.tenant_id {
                return Err(Denial::InvalidScope);
            }
            if entry
                .expires_at
                .is_some_and(|end| !(1..=MAX_TIME).contains(&end))
            {
                return Err(Denial::InvalidTime);
            }
            tags.push(entry.tag);
        }
        let assignment = assign::validate_assignment(
            primary,
            Policy {
                mailbox: self.mailbox,
                tags: &tags,
            },
            request.tag_id,
            self.target,
            self.hold,
            self.archive,
        )
        .map_err(Denial::Assignment)?;
        let selected = self
            .tags
            .iter()
            .find(|entry| entry.tag.id == request.tag_id)
            .ok_or(Denial::Assignment(assign::Error::TagNotInPolicy))?;
        // Default and folder policy slots are administered separately.
        if !matches!(
            (request.source, selected.tag.kind),
            (Source::User | Source::Rule, TagKind::Personal)
        ) {
            return Err(Denial::InvalidScope);
        }
        if !selected.enabled || assignment == Assignment::Disabled {
            return Err(Denial::Disabled);
        }
        if selected.expires_at.is_some_and(|end| now >= end) {
            return Err(Denial::Expired);
        }
        let days = selected.tag.retention_days.ok_or(Denial::Disabled)?;
        let deadline = days
            .checked_mul(SECONDS_PER_DAY)
            .and_then(|seconds| self.retention_start.checked_add(seconds))
            .filter(|&end| end <= MAX_TIME)
            .ok_or(Denial::InvalidTime)?;

        // The assignment check already vetoes both delete actions under a
        // legal hold. Also preserve the existing period on a non-delete change.
        let action = selected.tag.action;
        if self.hold != Some(Hold::None) && !self.current.permits(action, deadline, now) {
            return Err(Denial::HoldFloor);
        }
        if !self.compliance_lock.permits(action, deadline, now) {
            return Err(Denial::ComplianceFloor);
        }
        Ok(assignment)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_mailbox_policy::{Binding, FolderKind, State};
    use crate::mailbox_quota::{MailboxQuotas, QuotaError, Thresholds};
    use assign::{DefaultFolder, Error};

    const PRIMARY: Mailbox = Mailbox {
        tenant_id: 23,
        mailbox_id: 41,
    };
    const REQUEST: Request = Request {
        source: Source::User,
        tenant_id: PRIMARY.tenant_id,
        tag_id: 73,
    };
    const START: i64 = 100;
    const NOW: i64 = START + 20 * SECONDS_PER_DAY;
    const END: i64 = START + 30 * SECONDS_PER_DAY;
    const TAG: PolicyTag = PolicyTag {
        tenant_id: PRIMARY.tenant_id,
        tag: Tag {
            id: REQUEST.tag_id,
            kind: TagKind::Personal,
            action: Action::DeleteAndAllowRecovery,
            retention_days: Some(30),
        },
        enabled: true,
        expires_at: None,
    };

    fn snapshot(tags: &[PolicyTag]) -> Snapshot<'_> {
        Snapshot {
            mailbox: PRIMARY,
            target: Target::Item(FolderKind::User),
            tags,
            retention_start: START,
            current: Retention::Until(END + SECONDS_PER_DAY),
            hold: Some(Hold::None),
            compliance_lock: Retention::None,
            archive: None,
        }
    }

    fn check_both(live: &Snapshot<'_>, expected: Result<Assignment, Denial>) {
        for source in [Source::User, Source::Rule] {
            let request = Request { source, ..REQUEST };
            assert_eq!(
                evaluate(PRIMARY, request, live, NOW),
                AuditDescriptor {
                    source,
                    decision: expected
                }
            );
        }
    }

    #[test]
    fn compares_the_original_deadline_to_the_live_lock_to_the_second() {
        let mut live = snapshot(&[TAG]);
        let allowed = Ok(Assignment::Active(TAG.tag.action));
        // A shorter period is permissible down to the lock, never below it.
        for end in [NOW - 1, NOW, END - 1, END] {
            live.compliance_lock = Retention::Until(end);
            check_both(&live, allowed);
        }
        for lock in [Retention::Until(END + 1), Retention::Indefinite] {
            live.compliance_lock = lock;
            check_both(&live, Err(Denial::ComplianceFloor));
        }
    }

    #[test]
    fn holds_veto_deletion_even_when_the_requested_period_extends_retention() {
        for action in [Action::DeleteAndAllowRecovery, Action::PermanentlyDelete] {
            let mut tag = TAG;
            tag.tag.action = action;
            let tags = [tag];
            let mut live = snapshot(&tags);
            live.current = Retention::Until(END - 1);
            check_both(&live, Ok(Assignment::Active(action)));
            for hold in [Hold::Discovery, Hold::Litigation] {
                live.hold = Some(hold);
                check_both(&live, Err(Denial::Assignment(Error::Held)));
            }
        }
    }

    #[test]
    fn marking_must_respect_both_protections() {
        let mut mark = TAG;
        mark.tag.action = Action::MarkAsPastRetentionLimit;
        let tags = [mark];
        let mut live = snapshot(&tags);
        live.hold = Some(Hold::Discovery);
        live.compliance_lock = Retention::Until(END);
        check_both(&live, Err(Denial::HoldFloor));
        live.current = Retention::Indefinite;
        check_both(&live, Err(Denial::HoldFloor));
        live.current = Retention::Until(END);
        check_both(&live, Ok(Assignment::Active(mark.tag.action)));
        live.compliance_lock = Retention::Until(END + 1);
        check_both(&live, Err(Denial::ComplianceFloor));
    }

    #[test]
    fn users_and_rules_cannot_select_admin_slots_even_on_matching_targets() {
        for (kind, target) in [
            (TagKind::Default, Target::Mailbox),
            (
                TagKind::Rpt(DefaultFolder::Inbox),
                Target::Folder {
                    kind: FolderKind::System,
                    role: Some(DefaultFolder::Inbox),
                },
            ),
        ] {
            let mut admin = TAG;
            admin.tag.kind = kind;
            let tags = [admin];
            let mut live = snapshot(&tags);
            live.target = target;
            check_both(&live, Err(Denial::InvalidScope));

            admin.tag.id = 74;
            check_both(
                &snapshot(&[admin, TAG]),
                Ok(Assignment::Active(TAG.tag.action)),
            );
        }
    }

    fn archive() -> Result<ArchiveMailbox, QuotaError> {
        let limits = Thresholds::new(10, 20, 30)?;
        Ok(ArchiveMailbox {
            binding: Binding {
                primary: PRIMARY,
                archive: Mailbox {
                    mailbox_id: 42,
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
            primary_used_bytes: 1,
            archive_used_bytes: 1,
            capacity_bytes: 20,
            auto_expand: None,
        })
    }

    #[test]
    fn every_action_checks_the_supplied_archive_binding() -> Result<(), QuotaError> {
        let archive = archive()?;
        let valid = archive.binding;
        let mut wrong_primary = valid;
        wrong_primary.primary.mailbox_id = 43;
        let mut foreign = valid;
        foreign.archive.tenant_id = 24;
        let mut invalid_id = valid;
        invalid_id.archive.mailbox_id = 0;
        for action in [
            Action::DeleteAndAllowRecovery,
            Action::PermanentlyDelete,
            Action::MarkAsPastRetentionLimit,
            Action::MoveToArchive,
        ] {
            let mut tag = TAG;
            tag.tag.action = action;
            let tags = [tag];
            let mut live = snapshot(&tags);
            live.archive = Some(&archive);
            check_both(&live, Ok(Assignment::Active(action)));
            for binding in [
                wrong_primary,
                foreign,
                invalid_id,
                Binding {
                    archive: PRIMARY,
                    ..valid
                },
                Binding {
                    generation: 0,
                    ..valid
                },
            ] {
                let invalid = ArchiveMailbox { binding, ..archive };
                let mut live = snapshot(&tags);
                live.archive = Some(&invalid);
                check_both(&live, Err(Denial::InvalidScope));
            }
        }
        Ok(())
    }

    #[test]
    fn an_archive_schedule_cannot_replace_preservation() -> Result<(), QuotaError> {
        let archive = archive()?;
        let mut tag = TAG;
        tag.tag.action = Action::MoveToArchive;
        let tags = [tag];
        let mut live = snapshot(&tags);
        check_both(&live, Err(Denial::Assignment(Error::MissingArchive)));
        live.archive = Some(&archive);
        live.compliance_lock = Retention::Until(NOW + 1);
        check_both(&live, Err(Denial::ComplianceFloor));
        live.compliance_lock = Retention::Until(NOW);
        live.hold = Some(Hold::Litigation);
        check_both(&live, Err(Denial::HoldFloor));
        live.current = Retention::None;
        check_both(&live, Ok(Assignment::ArchiveCopyOnly));
        Ok(())
    }

    #[test]
    fn rejects_inactive_tags_even_when_the_id_and_period_match() {
        let mut tag = TAG;
        tag.expires_at = Some(NOW + 1);
        check_both(&snapshot(&[tag]), Ok(Assignment::Active(TAG.tag.action)));
        for expiry in [NOW, NOW - 1] {
            tag.expires_at = Some(expiry);
            check_both(&snapshot(&[tag]), Err(Denial::Expired));
        }
        tag = TAG;
        tag.enabled = false;
        check_both(&snapshot(&[tag]), Err(Denial::Disabled));
        tag = TAG;
        tag.tag.retention_days = None;
        check_both(&snapshot(&[tag]), Err(Denial::Disabled));
    }

    #[test]
    fn colliding_local_ids_do_not_cross_scopes() {
        let mut live = snapshot(&[TAG]);
        for tenant_id in [0, -1, 24] {
            let foreign = Request {
                tenant_id,
                ..REQUEST
            };
            assert_eq!(
                evaluate(PRIMARY, foreign, &live, NOW).decision,
                Err(Denial::InvalidScope)
            );
            let entry = PolicyTag { tenant_id, ..TAG };
            check_both(&snapshot(&[entry]), Err(Denial::InvalidScope));
            check_both(&snapshot(&[TAG, entry]), Err(Denial::InvalidScope));
        }
        live.mailbox.mailbox_id = 42;
        check_both(&live, Err(Denial::InvalidScope));
        live.mailbox.mailbox_id = 0;
        assert_eq!(
            evaluate(live.mailbox, REQUEST, &live, NOW).decision,
            Err(Denial::InvalidScope)
        );
    }

    #[test]
    fn validates_unused_rows_and_target_before_accepting_a_hit() {
        let invalid = |error| Err(Denial::Assignment(error));
        check_both(&snapshot(&[]), invalid(Error::InvalidTagCount));
        check_both(
            &snapshot(&[TAG; assign::MAX_POLICY_TAGS + 1]),
            invalid(Error::InvalidTagCount),
        );
        let mut other = PolicyTag {
            enabled: false,
            ..TAG
        };
        check_both(&snapshot(&[TAG, other]), invalid(Error::DuplicateTagId));
        other.tag.id = 74;
        check_both(&snapshot(&[other]), invalid(Error::TagNotInPolicy));
        check_both(
            &snapshot(&[TAG, other]),
            Ok(Assignment::Active(TAG.tag.action)),
        );
        other.expires_at = Some(i64::MAX);
        check_both(&snapshot(&[TAG, other]), Err(Denial::InvalidTime));
        other.expires_at = None;
        other.tag.retention_days = Some(i64::MAX);
        check_both(
            &snapshot(&[TAG, other]),
            invalid(Error::InvalidRetentionDays),
        );
        let mut live = snapshot(&[TAG]);
        live.target = Target::Mailbox;
        check_both(&live, invalid(Error::IncompatibleTarget));
    }

    #[test]
    fn incomplete_evidence_and_invalid_clocks_never_clear_protection() {
        let mut live = snapshot(&[TAG]);
        live.hold = None;
        check_both(&live, Err(Denial::Assignment(Error::UnknownHold)));
        live.hold = Some(Hold::None);
        for (state, error) in [
            (Retention::Unknown, Denial::UnknownRetention),
            (Retention::Until(0), Denial::InvalidTime),
            (Retention::Until(i64::MAX), Denial::InvalidTime),
        ] {
            live.current = state;
            check_both(&live, Err(error));
            live.current = Retention::None;
            live.compliance_lock = state;
            check_both(&live, Err(error));
            live.compliance_lock = Retention::None;
        }
        for now in [i64::MIN, START - 1, i64::MAX] {
            assert_eq!(
                evaluate(PRIMARY, REQUEST, &live, now).decision,
                Err(Denial::InvalidTime)
            );
        }
        live.retention_start = MAX_TIME;
        assert_eq!(
            evaluate(PRIMARY, REQUEST, &live, MAX_TIME).decision,
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn audit_outcomes_are_independent_of_all_identifiers() {
        for enabled in [true, false] {
            let mut entry = PolicyTag { enabled, ..TAG };
            let original = evaluate(PRIMARY, REQUEST, &snapshot(&[entry]), NOW);
            let mailbox = Mailbox {
                tenant_id: 801,
                mailbox_id: 802,
            };
            entry.tenant_id = mailbox.tenant_id;
            entry.tag.id = 803;
            let request = Request {
                tenant_id: mailbox.tenant_id,
                tag_id: entry.tag.id,
                ..REQUEST
            };
            let tags = [entry];
            let mut live = snapshot(&tags);
            live.mailbox = mailbox;
            assert_eq!(evaluate(mailbox, request, &live, NOW), original);
        }
    }
}
