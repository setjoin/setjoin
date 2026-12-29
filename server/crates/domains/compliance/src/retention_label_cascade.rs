//! Resolve one item's Exchange tags from a single verified snapshot.
//!
//! Specificity selects the action. A less specific policy can extend the
//! preservation period without supplying a more destructive action. Archive
//! schedules only move content and do not set a deletion deadline.
//!
//! Supply item-scoped holds, including litigation, applicable in-place
//! eDiscovery holds and retention locks. Treat incomplete search coverage as
//! held. A hold also pauses moves and marking, as in the governance engine.
//! Recheck protection at write time. This resolver never authorizes a deletion,
//! even when the configured deletion period has elapsed.
#![forbid(unsafe_code)]

pub use crate::mrm_retention_tags::{Holds, PolicyTags, RetentionAction, RetentionPolicyTag};

const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    Item,
    Folder,
    Default,
    Archive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    RetainUnderHold,
    RetainUntagged,
    RetainDisabled,
    RetainNotDue,
    RetainExpired,
    MoveToArchive,
    MarkAsPastRetentionLimit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "only the decision indicates a permitted action"]
pub struct Resolution {
    /// First present tag, including an explicit disabled override.
    pub inherited: Option<(Source, RetentionPolicyTag)>,
    /// Longest enabled preservation period. Equal periods favor specificity.
    pub preservation: Option<(Source, RetentionPolicyTag)>,
    pub age_days: i64,
    pub holds: Holds,
    pub decision: Decision,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "check both decisions before acting"]
pub struct RetentionTracks {
    pub policy: Resolution,
    pub archive: Option<Resolution>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidTagId(Source),
    InvalidArchiveAction,
    InvalidPeriod(Source),
    AgeOverflow,
    FutureStart,
}

/// Evaluate the explicit archive schedule independently of item, folder and
/// default tags. Both tracks use the same age and holds. A disabled archive
/// tag still produces a report. Invalid input on either track rejects both.
pub fn resolve_tracks(
    tags: PolicyTags,
    archive: Option<RetentionPolicyTag>,
    holds: Holds,
    start_unix_seconds: i64,
    now_unix_seconds: i64,
) -> Result<RetentionTracks, Error> {
    let policy = resolve(tags, None, holds, start_unix_seconds, now_unix_seconds)?;
    if archive.is_some_and(|tag| tags.conflicts_with(tag)) {
        return Err(Error::InvalidTagId(Source::Archive));
    }
    let archive = archive
        .map(|tag| {
            resolve(
                PolicyTags::default(),
                Some(tag),
                holds,
                start_unix_seconds,
                now_unix_seconds,
            )
        })
        .transpose()?;
    Ok(RetentionTracks { policy, archive })
}

/// Resolve personal (item), folder, default, then archive, in that order.
/// This single decision treats archive as a fallback. Use [`resolve_tracks`]
/// when the explicit archive schedule applies alongside the policy.
/// All periods start at the same instant and count complete 24-hour days.
/// Only an absent tag inherits. Invalid inputs fail the whole resolution,
/// including a malformed lower-priority preservation period.
pub fn resolve(
    tags: PolicyTags,
    archive: Option<RetentionPolicyTag>,
    holds: Holds,
    start_unix_seconds: i64,
    now_unix_seconds: i64,
) -> Result<Resolution, Error> {
    use RetentionAction::*;

    let age = now_unix_seconds
        .checked_sub(start_unix_seconds)
        .ok_or(Error::AgeOverflow)?;
    if age < 0 {
        return Err(Error::FutureStart);
    }
    let age_days = age / SECONDS_PER_DAY;
    let mut inherited = None;
    let mut preservation = None;
    let mut longest_days = 0;
    for (source, candidate) in [
        (Source::Item, tags.personal),
        (Source::Folder, tags.folder),
        (Source::Default, tags.default),
        (Source::Archive, archive),
    ] {
        let Some(tag) = candidate else { continue };
        if tag.id <= 0 || tags.conflicts_with(tag) {
            return Err(Error::InvalidTagId(source));
        }
        if source == Source::Archive && tag.action != MoveToArchive {
            return Err(Error::InvalidArchiveAction);
        }
        inherited.get_or_insert((source, tag));
        let Some(days) = tag.retention_days else {
            continue;
        };
        if days <= 0 || days.checked_mul(SECONDS_PER_DAY).is_none() {
            return Err(Error::InvalidPeriod(source));
        }
        if tag.action != MoveToArchive && days > longest_days {
            longest_days = days;
            preservation = Some((source, tag));
        }
    }

    let decision = if holds.litigation || holds.in_place || holds.retention_lock {
        Decision::RetainUnderHold
    } else if let Some((_, tag)) = inherited {
        match (tag.action, tag.retention_days) {
            (_, None) => Decision::RetainDisabled,
            (_, Some(days)) if age_days < days => Decision::RetainNotDue,
            (MoveToArchive, _) => Decision::MoveToArchive,
            _ if age_days < longest_days => Decision::RetainNotDue,
            (MarkAsPastRetentionLimit, _) => Decision::MarkAsPastRetentionLimit,
            (DeleteAndAllowRecovery | PermanentlyDelete, _) => Decision::RetainExpired,
        }
    } else {
        Decision::RetainUntagged
    };
    Ok(Resolution {
        inherited,
        preservation,
        age_days,
        holds,
        decision,
    })
}

#[cfg(test)]
mod tests {
    use super::RetentionAction::*;
    use super::*;

    const CLEAR: Holds = Holds {
        litigation: false,
        in_place: false,
        retention_lock: false,
    };
    const ITEM: RetentionPolicyTag = RetentionPolicyTag {
        id: 1,
        action: DeleteAndAllowRecovery,
        retention_days: Some(1),
    };
    const FOLDER: RetentionPolicyTag = RetentionPolicyTag {
        id: 2,
        action: MarkAsPastRetentionLimit,
        retention_days: Some(2),
    };
    const DEFAULT: RetentionPolicyTag = RetentionPolicyTag {
        id: 3,
        action: PermanentlyDelete,
        retention_days: Some(3),
    };
    const ARCHIVE: RetentionPolicyTag = RetentionPolicyTag {
        id: 4,
        action: MoveToArchive,
        retention_days: Some(4),
    };
    const TAGS: PolicyTags = PolicyTags {
        personal: Some(ITEM),
        folder: Some(FOLDER),
        default: Some(DEFAULT),
    };

    #[test]
    fn first_present_tag_supplies_the_action_even_after_expiry() -> Result<(), Error> {
        let mut tags = TAGS;
        for (source, tag, decision) in [
            (Source::Item, ITEM, Decision::RetainExpired),
            (Source::Folder, FOLDER, Decision::MarkAsPastRetentionLimit),
            (Source::Default, DEFAULT, Decision::RetainExpired),
            (Source::Archive, ARCHIVE, Decision::MoveToArchive),
        ] {
            let report = resolve(tags, Some(ARCHIVE), CLEAR, 0, 345_600)?;
            assert_eq!(report.inherited, Some((source, tag)));
            assert_eq!(report.decision, decision);
            match source {
                Source::Item => tags.personal = None,
                Source::Folder => tags.folder = None,
                Source::Default => tags.default = None,
                Source::Archive => assert_eq!(report.preservation, None),
            }
        }
        let untagged = resolve(tags, None, CLEAR, 0, i64::MAX)?;
        assert_eq!(untagged.inherited, None);
        assert_eq!(untagged.preservation, None);
        assert_eq!(untagged.decision, Decision::RetainUntagged);
        Ok(())
    }

    #[test]
    fn longest_period_controls_expiry_to_the_second() -> Result<(), Error> {
        let early = resolve(TAGS, Some(ARCHIVE), CLEAR, -10, 259_189)?;
        assert_eq!(early.inherited, Some((Source::Item, ITEM)));
        assert_eq!(early.preservation, Some((Source::Default, DEFAULT)));
        assert_eq!(early.age_days, 2);
        assert_eq!(early.decision, Decision::RetainNotDue);
        let due = resolve(TAGS, Some(ARCHIVE), CLEAR, -10, 259_190)?;
        assert_eq!(due.age_days, 3);
        assert_eq!(due.decision, Decision::RetainExpired);
        assert_eq!(resolve(TAGS, Some(ARCHIVE), CLEAR, -10, 259_190)?, due);
        Ok(())
    }

    #[test]
    fn archive_schedule_is_independent_of_policy_inheritance() -> Result<(), Error> {
        let archive = RetentionPolicyTag {
            retention_days: Some(1),
            ..ARCHIVE
        };
        let due = resolve_tracks(TAGS, Some(archive), CLEAR, 0, SECONDS_PER_DAY)?;
        assert_eq!(due.policy.decision, Decision::RetainNotDue);
        assert_eq!(due.policy.preservation, Some((Source::Default, DEFAULT)));
        let movement = due.archive.unwrap();
        assert_eq!(movement.inherited, Some((Source::Archive, archive)));
        assert_eq!(movement.decision, Decision::MoveToArchive);
        assert_eq!(movement.preservation, None);

        let disabled = PolicyTags {
            personal: Some(RetentionPolicyTag {
                retention_days: None,
                ..ITEM
            }),
            ..TAGS
        };
        let report = resolve_tracks(disabled, Some(archive), CLEAR, 0, SECONDS_PER_DAY)?;
        assert_eq!(report.policy.decision, Decision::RetainDisabled);
        assert_eq!(report.archive, Some(movement));
        Ok(())
    }

    #[test]
    fn tag_definitions_must_agree_across_policy_and_archive() -> Result<(), Error> {
        let mut tags = PolicyTags {
            personal: Some(DEFAULT),
            folder: Some(DEFAULT),
            default: None,
        };
        let now = 3 * SECONDS_PER_DAY;
        assert_eq!(
            resolve(tags, None, CLEAR, 0, now)?.decision,
            Decision::RetainExpired
        );
        let archive = RetentionPolicyTag {
            action: MoveToArchive,
            ..DEFAULT
        };
        assert_eq!(
            resolve_tracks(tags, Some(archive), CLEAR, 0, now),
            Err(Error::InvalidTagId(Source::Archive))
        );
        assert_eq!(
            resolve(tags, Some(archive), CLEAR, 0, now),
            Err(Error::InvalidTagId(Source::Archive))
        );
        tags.folder = Some(archive);
        assert_eq!(
            resolve(tags, None, CLEAR, 0, now),
            Err(Error::InvalidTagId(Source::Item))
        );
        Ok(())
    }

    #[test]
    fn both_tracks_share_holds_and_fail_closed_together() -> Result<(), Error> {
        let holds = Holds {
            retention_lock: true,
            ..CLEAR
        };
        let report = resolve_tracks(TAGS, Some(ARCHIVE), holds, 0, i64::MAX)?;
        assert_eq!(report.policy.decision, Decision::RetainUnderHold);
        assert_eq!(report.archive.unwrap().decision, Decision::RetainUnderHold);
        assert_eq!(
            resolve_tracks(TAGS, Some(DEFAULT), CLEAR, 0, i64::MAX),
            Err(Error::InvalidArchiveAction)
        );
        Ok(())
    }

    #[test]
    fn archive_can_move_content_before_preservation_ends() -> Result<(), Error> {
        let early_move = RetentionPolicyTag {
            retention_days: Some(1),
            ..ARCHIVE
        };
        let tags = PolicyTags {
            personal: Some(early_move),
            ..TAGS
        };
        let early = resolve(tags, None, CLEAR, 0, 86_399)?;
        assert_eq!(early.decision, Decision::RetainNotDue);
        let due = resolve(tags, None, CLEAR, 0, 86_400)?;
        assert_eq!(due.decision, Decision::MoveToArchive);
        assert_eq!(due.preservation, Some((Source::Default, DEFAULT)));
        Ok(())
    }

    #[test]
    fn preservation_ties_favor_the_more_specific_source() -> Result<(), Error> {
        let folder = RetentionPolicyTag {
            retention_days: Some(3),
            ..FOLDER
        };
        let mut tags = PolicyTags {
            folder: Some(folder),
            ..TAGS
        };
        let report = resolve(tags, None, CLEAR, 0, 86_400)?;
        assert_eq!(report.preservation, Some((Source::Folder, folder)));
        assert_eq!(report.decision, Decision::RetainNotDue);
        for days in [3, 5] {
            let item = RetentionPolicyTag {
                retention_days: Some(days),
                ..ITEM
            };
            tags.personal = Some(item);
            let report = resolve(tags, None, CLEAR, 0, 86_400)?;
            assert_eq!(report.preservation, Some((Source::Item, item)));
        }
        Ok(())
    }

    #[test]
    fn disabled_tags_stop_inheritance() -> Result<(), Error> {
        let disabled = RetentionPolicyTag {
            retention_days: None,
            ..ITEM
        };
        for tags in [
            PolicyTags {
                personal: Some(disabled),
                ..TAGS
            },
            PolicyTags {
                personal: None,
                folder: Some(disabled),
                ..TAGS
            },
            PolicyTags {
                default: Some(disabled),
                ..PolicyTags::default()
            },
        ] {
            let report = resolve(tags, Some(ARCHIVE), CLEAR, 0, i64::MAX)?;
            assert_eq!(report.decision, Decision::RetainDisabled);
        }
        Ok(())
    }

    #[test]
    fn all_hold_combinations_veto_both_deletions_and_pause_other_actions() -> Result<(), Error> {
        for flags in 1..8 {
            let holds = Holds {
                litigation: flags & 1 != 0,
                in_place: flags & 2 != 0,
                retention_lock: flags & 4 != 0,
            };
            for personal in [Some(ITEM), Some(DEFAULT), Some(FOLDER), Some(ARCHIVE), None] {
                let tags = PolicyTags {
                    personal,
                    ..PolicyTags::default()
                };
                let report = resolve(tags, None, holds, 0, i64::MAX)?;
                assert_eq!(report.holds, holds);
                assert_eq!(report.decision, Decision::RetainUnderHold);
            }
        }
        Ok(())
    }

    #[test]
    fn malformed_candidates_and_times_cannot_produce_an_action() {
        assert_eq!(resolve(TAGS, None, CLEAR, 1, 0), Err(Error::FutureStart));
        assert_eq!(
            resolve(TAGS, None, CLEAR, i64::MIN, i64::MAX),
            Err(Error::AgeOverflow)
        );
        assert_eq!(
            resolve(PolicyTags::default(), Some(DEFAULT), CLEAR, 0, i64::MAX),
            Err(Error::InvalidArchiveAction)
        );
        let bad_id = RetentionPolicyTag { id: 0, ..ITEM };
        let tags = PolicyTags {
            personal: Some(bad_id),
            ..TAGS
        };
        assert_eq!(
            resolve(tags, None, CLEAR, 0, i64::MAX),
            Err(Error::InvalidTagId(Source::Item))
        );
        for days in [0, -1, i64::MAX] {
            let tags = PolicyTags {
                folder: Some(RetentionPolicyTag {
                    retention_days: Some(days),
                    ..FOLDER
                }),
                ..TAGS
            };
            assert_eq!(
                resolve(tags, None, CLEAR, 0, i64::MAX),
                Err(Error::InvalidPeriod(Source::Folder))
            );
        }
    }
}
