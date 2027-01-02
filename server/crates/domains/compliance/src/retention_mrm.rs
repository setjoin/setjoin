//! In-memory MRM evaluation for one item. The caller supplies the applicable
//! tags, retention start, evaluation time and holds covering this item.
//! Reports describe a snapshot. A writer must recheck holds before any purge.
#![forbid(unsafe_code)]

const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetentionAction {
    MoveToArchive,
    DeleteAndAllowRecovery,
    PermanentlyDelete,
    MarkAsPastRetentionLimit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionPolicyTag {
    pub id: i64,
    pub action: RetentionAction,
    /// A positive number of complete days, or `None` for a disabled tag.
    pub retention_days: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TagSource {
    Personal,
    Folder,
    Default,
}

/// One candidate per scope. An absent tag inherits from the next scope.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PolicyTags {
    pub personal: Option<RetentionPolicyTag>,
    pub folder: Option<RetentionPolicyTag>,
    pub default: Option<RetentionPolicyTag>,
}

impl PolicyTags {
    pub(crate) fn conflicts_with(self, tag: RetentionPolicyTag) -> bool {
        [self.personal, self.folder, self.default]
            .into_iter()
            .flatten()
            .any(|other| other.id == tag.id && other != tag)
    }

    fn resolve(self) -> Option<(TagSource, RetentionPolicyTag)> {
        self.personal
            .map(|tag| (TagSource::Personal, tag))
            .or_else(|| self.folder.map(|tag| (TagSource::Folder, tag)))
            .or_else(|| self.default.map(|tag| (TagSource::Default, tag)))
    }
}

/// In-Place Hold must already be scoped to the item by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Holds {
    pub litigation: bool,
    pub in_place: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    NoTag,
    Disabled,
    NotDue,
    PurgeBlockedByHold,
    Apply(RetentionAction),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActionReport {
    pub age_days: i64,
    /// Records the policy as configured. Only `Decision::Apply` recommends an action.
    pub selected: Option<(TagSource, RetentionPolicyTag)>,
    pub holds: Holds,
    pub decision: Decision,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvaluationError {
    FutureStart,
    AgeOverflow,
    InvalidTagId,
    NonPositiveRetentionDays,
    RetentionOverflow,
}

impl RetentionPolicyTag {
    fn decide(self, age_seconds: i64, holds: Holds) -> Result<Decision, EvaluationError> {
        if self.id <= 0 {
            return Err(EvaluationError::InvalidTagId);
        }
        let Some(days) = self.retention_days else {
            return Ok(Decision::Disabled);
        };
        if days <= 0 {
            return Err(EvaluationError::NonPositiveRetentionDays);
        }
        let limit = days
            .checked_mul(SECONDS_PER_DAY)
            .ok_or(EvaluationError::RetentionOverflow)?;
        if age_seconds < limit {
            return Ok(Decision::NotDue);
        }
        if self.action == RetentionAction::PermanentlyDelete && (holds.litigation || holds.in_place)
        {
            return Ok(Decision::PurgeBlockedByHold);
        }
        Ok(Decision::Apply(self.action))
    }
}

/// Evaluate at an explicit Unix timestamp in seconds. A day is exactly 24 hours.
/// A disabled or invalid winning tag never falls through to a lower priority.
/// Recoverable deletion must preserve the held copy. Neither hold permits a purge.
pub fn evaluate(
    tags: PolicyTags,
    holds: Holds,
    start_unix_seconds: i64,
    now_unix_seconds: i64,
) -> Result<ActionReport, EvaluationError> {
    let age = now_unix_seconds
        .checked_sub(start_unix_seconds)
        .ok_or(EvaluationError::AgeOverflow)?;
    if age < 0 {
        return Err(EvaluationError::FutureStart);
    }

    let selected = tags.resolve();
    let decision = match selected {
        None => Decision::NoTag,
        Some((_, tag)) => {
            let decision = tag.decide(age, holds)?;
            if tags.conflicts_with(tag) {
                return Err(EvaluationError::InvalidTagId);
            }
            decision
        }
    };
    Ok(ActionReport {
        age_days: age / SECONDS_PER_DAY,
        selected,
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
    };
    const PURGE: RetentionPolicyTag = RetentionPolicyTag {
        id: 1,
        action: PermanentlyDelete,
        retention_days: Some(1),
    };

    fn policy(tag: RetentionPolicyTag) -> PolicyTags {
        PolicyTags {
            default: Some(tag),
            ..PolicyTags::default()
        }
    }

    #[test]
    fn personal_then_folder_then_default_then_no_tag() -> Result<(), EvaluationError> {
        let folder = RetentionPolicyTag {
            id: 2,
            action: MoveToArchive,
            ..PURGE
        };
        let personal = RetentionPolicyTag {
            id: 3,
            action: MarkAsPastRetentionLimit,
            retention_days: Some(30),
        };
        let mut tags = policy(PURGE);
        tags.folder = Some(folder);
        tags.personal = Some(personal);
        let report = evaluate(tags, CLEAR, 0, 86_400)?;
        assert_eq!(report.selected, Some((TagSource::Personal, personal)));
        assert_eq!(report.decision, Decision::NotDue);

        tags.personal = None;
        let report = evaluate(tags, CLEAR, 0, 86_400)?;
        assert_eq!(report.selected, Some((TagSource::Folder, folder)));
        assert_eq!(report.decision, Decision::Apply(MoveToArchive));

        tags.folder = None;
        let report = evaluate(tags, CLEAR, 0, 86_400)?;
        assert_eq!(report.selected, Some((TagSource::Default, PURGE)));
        assert_eq!(report.decision, Decision::Apply(PermanentlyDelete));

        tags.default = None;
        let report = evaluate(tags, CLEAR, 0, 86_400)?;
        assert_eq!(report.selected, None);
        assert_eq!(report.decision, Decision::NoTag);
        Ok(())
    }

    #[test]
    fn disabled_or_invalid_override_never_inherits_a_purge() {
        for (days, expected) in [
            (None, Ok(Decision::Disabled)),
            (Some(0), Err(EvaluationError::NonPositiveRetentionDays)),
            (Some(-1), Err(EvaluationError::NonPositiveRetentionDays)),
            (Some(i64::MAX), Err(EvaluationError::RetentionOverflow)),
        ] {
            let mut tags = policy(PURGE);
            tags.personal = Some(RetentionPolicyTag {
                id: 2,
                retention_days: days,
                ..PURGE
            });
            assert_eq!(
                evaluate(tags, CLEAR, 0, i64::MAX).map(|r| r.decision),
                expected
            );
        }
    }

    #[test]
    fn conflicting_definition_of_winning_tag_cannot_trigger_purge() -> Result<(), EvaluationError> {
        let mut tags = policy(PURGE);
        tags.personal = Some(PURGE);
        assert_eq!(
            evaluate(tags, CLEAR, 0, SECONDS_PER_DAY)?.decision,
            Decision::Apply(PermanentlyDelete)
        );
        tags.default = Some(RetentionPolicyTag {
            retention_days: Some(30),
            ..PURGE
        });
        assert_eq!(
            evaluate(tags, CLEAR, 0, SECONDS_PER_DAY),
            Err(EvaluationError::InvalidTagId)
        );
        Ok(())
    }

    #[test]
    fn invalid_winning_tag_cannot_authorize_or_inherit_a_purge() {
        for id in [0, -1, i64::MIN] {
            for retention_days in [Some(1), None] {
                let mut tags = policy(PURGE);
                tags.personal = Some(RetentionPolicyTag {
                    id,
                    retention_days,
                    ..PURGE
                });
                assert_eq!(
                    evaluate(tags, CLEAR, 0, 86_400),
                    Err(EvaluationError::InvalidTagId)
                );
            }
        }
    }

    #[test]
    fn either_hold_vetoes_only_permanent_deletion() -> Result<(), EvaluationError> {
        for (litigation, in_place) in [(true, false), (false, true), (true, true)] {
            let holds = Holds {
                litigation,
                in_place,
            };
            for action in [
                MoveToArchive,
                DeleteAndAllowRecovery,
                MarkAsPastRetentionLimit,
            ] {
                let tags = policy(RetentionPolicyTag { action, ..PURGE });
                assert_eq!(
                    evaluate(tags, holds, 0, 86_400)?.decision,
                    Decision::Apply(action)
                );
            }
            let tags = PolicyTags {
                personal: Some(PURGE),
                folder: Some(RetentionPolicyTag {
                    id: 2,
                    action: MoveToArchive,
                    ..PURGE
                }),
                default: None,
            };
            assert_eq!(
                evaluate(tags, holds, 0, 172_800)?,
                ActionReport {
                    age_days: 2,
                    selected: Some((TagSource::Personal, PURGE)),
                    holds,
                    decision: Decision::PurgeBlockedByHold,
                }
            );
        }
        Ok(())
    }

    #[test]
    fn expiry_is_inclusive_and_independent_of_calendar_midnight() -> Result<(), EvaluationError> {
        let tags = policy(PURGE);
        let early = evaluate(tags, CLEAR, -10, 86_389)?;
        assert_eq!(early.age_days, 0);
        assert_eq!(early.decision, Decision::NotDue);
        let due = evaluate(tags, CLEAR, -10, 86_390)?;
        assert_eq!(due.age_days, 1);
        assert_eq!(due.decision, Decision::Apply(PermanentlyDelete));
        assert_eq!(evaluate(tags, CLEAR, -10, 86_390)?, due);
        Ok(())
    }

    #[test]
    fn invalid_age_cannot_trigger_a_purge() {
        let tags = policy(PURGE);
        assert_eq!(
            evaluate(tags, CLEAR, 1, 0),
            Err(EvaluationError::FutureStart)
        );
        assert_eq!(
            evaluate(tags, CLEAR, i64::MIN, i64::MAX),
            Err(EvaluationError::AgeOverflow)
        );
    }
}
