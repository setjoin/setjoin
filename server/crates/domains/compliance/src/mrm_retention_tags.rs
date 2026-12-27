//! Exchange MRM decisions for one item, with a hold veto on both kinds of deletion.
//!
//! Supply applicable [`PolicyTags`] in descending priority. An item's Personal
//! tag (`personal`) overrides the folder Retention Policy Tag (`folder`, RPT),
//! which overrides the Default Policy Tag (`default`, DPT). An absent tag
//! inherits. A Personal tag with `retention_days: None` explicitly opts out.
//! Only [`Decision::Apply`] recommends an action. Recheck holds at write time.
#![forbid(unsafe_code)]

use crate::retention_mrm;
pub use crate::retention_mrm::{
    EvaluationError, PolicyTags, RetentionAction, RetentionPolicyTag, TagSource,
};

/// Active protections covering this item at the time of evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Holds {
    pub litigation: bool,
    pub in_place: bool,
    pub retention_lock: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    NoTag,
    ItemOptOut,
    Disabled,
    NotDue,
    RetainUnderHold,
    Apply(RetentionAction),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActionReport {
    pub age_days: i64,
    /// The winning configuration, even when its action was blocked.
    pub selected: Option<(TagSource, RetentionPolicyTag)>,
    pub holds: Holds,
    pub decision: Decision,
}

/// Expiry is inclusive after the configured number of complete 24-hour days.
/// Invalid ages and invalid winning tags return an error without falling back.
pub fn evaluate(
    tags: PolicyTags,
    holds: Holds,
    start_unix_seconds: i64,
    now_unix_seconds: i64,
) -> Result<ActionReport, EvaluationError> {
    use retention_mrm::Decision as Base;
    use RetentionAction::{DeleteAndAllowRecovery, PermanentlyDelete};

    let report = retention_mrm::evaluate(
        tags,
        retention_mrm::Holds {
            litigation: holds.litigation,
            in_place: holds.in_place,
        },
        start_unix_seconds,
        now_unix_seconds,
    )?;

    let protected = holds.litigation || holds.in_place || holds.retention_lock;
    let decision = match report.decision {
        Base::NoTag => Decision::NoTag,
        Base::Disabled if matches!(report.selected, Some((TagSource::Personal, _))) => {
            Decision::ItemOptOut
        }
        Base::Disabled => Decision::Disabled,
        Base::NotDue => Decision::NotDue,
        Base::PurgeBlockedByHold => Decision::RetainUnderHold,
        Base::Apply(DeleteAndAllowRecovery | PermanentlyDelete) if protected => {
            Decision::RetainUnderHold
        }
        Base::Apply(action) => Decision::Apply(action),
    };
    Ok(ActionReport {
        age_days: report.age_days,
        selected: report.selected,
        holds,
        decision,
    })
}

#[cfg(test)]
mod tests {
    use super::RetentionAction::{DeleteAndAllowRecovery, MoveToArchive, PermanentlyDelete};
    use super::*;

    const CLEAR: Holds = Holds {
        litigation: false,
        in_place: false,
        retention_lock: false,
    };
    const DPT: RetentionPolicyTag = RetentionPolicyTag {
        id: 1,
        action: PermanentlyDelete,
        retention_days: Some(1),
    };
    const RPT: RetentionPolicyTag = RetentionPolicyTag {
        id: 2,
        action: DeleteAndAllowRecovery,
        ..DPT
    };
    const PERSONAL: RetentionPolicyTag = RetentionPolicyTag {
        id: 3,
        action: MoveToArchive,
        retention_days: Some(2),
    };
    const TAGS: PolicyTags = PolicyTags {
        personal: Some(PERSONAL),
        folder: Some(RPT),
        default: Some(DPT),
    };

    #[test]
    fn winning_tag_controls_expiry_and_action() -> Result<(), EvaluationError> {
        let mut tags = TAGS;
        let early = evaluate(tags, CLEAR, -10, 172_789)?;
        assert_eq!(early.selected, Some((TagSource::Personal, PERSONAL)));
        assert_eq!(early.age_days, 1);
        assert_eq!(early.decision, Decision::NotDue);
        let due = evaluate(tags, CLEAR, -10, 172_790)?;
        assert_eq!(due.age_days, 2);
        assert_eq!(due.decision, Decision::Apply(MoveToArchive));

        tags.personal = None;
        let folder = evaluate(tags, CLEAR, 0, 86_400)?;
        assert_eq!(folder.selected, Some((TagSource::Folder, RPT)));
        assert_eq!(folder.decision, Decision::Apply(DeleteAndAllowRecovery));

        tags.folder = None;
        let default = evaluate(tags, CLEAR, 0, 86_400)?;
        assert_eq!(default.selected, Some((TagSource::Default, DPT)));
        assert_eq!(default.decision, Decision::Apply(PermanentlyDelete));

        tags.default = None;
        assert_eq!(evaluate(tags, CLEAR, 0, 86_400)?.decision, Decision::NoTag);
        Ok(())
    }

    #[test]
    fn opt_out_and_disabled_folder_stop_inheritance() -> Result<(), EvaluationError> {
        let opt_out = RetentionPolicyTag {
            retention_days: None,
            ..PERSONAL
        };
        let mut tags = TAGS;
        tags.personal = Some(opt_out);
        let report = evaluate(tags, CLEAR, 0, i64::MAX)?;
        assert_eq!(report.selected, Some((TagSource::Personal, opt_out)));
        assert_eq!(report.decision, Decision::ItemOptOut);

        tags.personal = None;
        tags.folder = Some(RetentionPolicyTag {
            retention_days: None,
            ..RPT
        });
        assert_eq!(
            evaluate(tags, CLEAR, 0, i64::MAX)?.decision,
            Decision::Disabled
        );
        Ok(())
    }

    #[test]
    fn every_hold_blocks_both_deletions_but_allows_archive() -> Result<(), EvaluationError> {
        for flags in 0..8 {
            let holds = Holds {
                litigation: flags & 1 != 0,
                in_place: flags & 2 != 0,
                retention_lock: flags & 4 != 0,
            };
            for action in [DeleteAndAllowRecovery, PermanentlyDelete, MoveToArchive] {
                let expected = if holds == CLEAR || action == MoveToArchive {
                    Decision::Apply(action)
                } else {
                    Decision::RetainUnderHold
                };
                let tag = RetentionPolicyTag { action, ..PERSONAL };
                let default = PolicyTags {
                    default: Some(tag),
                    ..PolicyTags::default()
                };
                let folder = PolicyTags {
                    personal: None,
                    folder: Some(tag),
                    ..TAGS
                };
                let item = PolicyTags {
                    personal: Some(tag),
                    ..TAGS
                };
                for (source, tags) in [
                    (TagSource::Personal, item),
                    (TagSource::Folder, folder),
                    (TagSource::Default, default),
                ] {
                    let report = evaluate(tags, holds, 0, 172_800)?;
                    assert_eq!(report.decision, expected, "{holds:?} {source:?} {action:?}");
                    assert_eq!(report.selected, Some((source, tag)));
                    assert_eq!(report.holds, holds);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_times_and_periods_cannot_trigger_deletion() {
        assert_eq!(
            evaluate(TAGS, CLEAR, 1, 0),
            Err(EvaluationError::FutureStart)
        );
        assert_eq!(
            evaluate(TAGS, CLEAR, i64::MIN, i64::MAX),
            Err(EvaluationError::AgeOverflow)
        );
        for (days, error) in [
            (0, EvaluationError::NonPositiveRetentionDays),
            (-1, EvaluationError::NonPositiveRetentionDays),
            (i64::MAX, EvaluationError::RetentionOverflow),
        ] {
            let tags = PolicyTags {
                personal: Some(RetentionPolicyTag {
                    retention_days: Some(days),
                    ..DPT
                }),
                ..TAGS
            };
            assert_eq!(evaluate(tags, CLEAR, 0, i64::MAX), Err(error));
        }
    }
}
