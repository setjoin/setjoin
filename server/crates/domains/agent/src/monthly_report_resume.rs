//! I02 Stage A. Verify monthly report progress without rendering or sending mail.
//! Restore checkpoints only from trusted storage. Supply the authenticated tenant
//! and freshly verified snapshot digest on every call. Retain the draft registry
//! independently so a lost checkpoint write can replay the same draft insertion.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Also the unique key for the report's personal draft.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct ReportKey {
    pub tenant_id: i64,
    pub period_yyyymm: u32,
    pub source_snapshot_sha256: [u8; 32],
}

/// The first uncommitted stage. Only verified totals can reach PDF rendering.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Stage {
    GatherData,
    ComputeTotals,
    RenderPdf,
    DraftEmail { pdf_sha256: [u8; 32] },
    Completed { pdf_sha256: [u8; 32] },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Draft {
    pub pdf_sha256: [u8; 32],
    pub total_minor: i64,
}

/// Caller-owned model of an atomic insert-or-read by report key.
pub type DraftStore = HashMap<ReportKey, Draft>;

pub enum Commit<'a> {
    GatherData,
    /// All amounts from the pinned snapshot in the same integer minor unit.
    ComputeTotals(&'a [i64]),
    RenderPdf {
        pdf_sha256: [u8; 32],
    },
    DraftEmail(&'a mut DraftStore),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResumeError {
    InvalidTenant,
    InvalidPeriod,
    TenantMismatch,
    PeriodMismatch,
    SnapshotDrift,
    OutOfOrder,
    TotalOverflow,
    TotalMismatch,
    DraftConflict,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Checkpoint {
    key: ReportKey,
    expected_total_minor: i64,
    checked_total_minor: Option<i64>,
    next: Stage,
}

impl ReportKey {
    fn validate(self) -> Result<(), ResumeError> {
        if self.tenant_id <= 0 {
            return Err(ResumeError::InvalidTenant);
        }
        if !(1000..=9999).contains(&(self.period_yyyymm / 100))
            || !(1..=12).contains(&(self.period_yyyymm % 100))
        {
            return Err(ResumeError::InvalidPeriod);
        }
        Ok(())
    }
}

impl Checkpoint {
    /// Pin the independently approved total before accepting any stage output.
    pub fn new(key: ReportKey, expected_total_minor: i64) -> Result<Self, ResumeError> {
        key.validate()?;
        Ok(Self {
            key,
            expected_total_minor,
            checked_total_minor: None,
            next: Stage::GatherData,
        })
    }

    /// Check the live binding even for replay of a completed report.
    pub fn resume(&self, current: ReportKey) -> Result<Stage, ResumeError> {
        current.validate()?;
        if current.tenant_id != self.key.tenant_id {
            return Err(ResumeError::TenantMismatch);
        }
        if current.period_yyyymm != self.key.period_yyyymm {
            return Err(ResumeError::PeriodMismatch);
        }
        if current.source_snapshot_sha256 != self.key.source_snapshot_sha256 {
            return Err(ResumeError::SnapshotDrift);
        }
        // A restored stage must agree with the independently saved calculation.
        let required_total = match self.next {
            Stage::GatherData | Stage::ComputeTotals => None,
            Stage::RenderPdf | Stage::DraftEmail { .. } | Stage::Completed { .. } => {
                Some(self.expected_total_minor)
            }
        };
        if self.checked_total_minor != required_total {
            return Err(ResumeError::TotalMismatch);
        }
        Ok(self.next)
    }

    /// Commit at most one stage. Earlier acknowledgements are no-ops and
    /// failures leave both the checkpoint and the draft registry unchanged.
    pub fn commit(&mut self, current: ReportKey, step: Commit<'_>) -> Result<Stage, ResumeError> {
        use Stage::*;

        let next = self.resume(current)?;
        self.next = match (next, step) {
            (GatherData, Commit::GatherData) => ComputeTotals,
            (ComputeTotals, Commit::ComputeTotals(amounts)) => {
                let total = amounts
                    .iter()
                    .copied()
                    .try_fold(0_i64, i64::checked_add)
                    .ok_or(ResumeError::TotalOverflow)?;
                if total != self.expected_total_minor {
                    return Err(ResumeError::TotalMismatch);
                }
                self.checked_total_minor = Some(total);
                RenderPdf
            }
            (RenderPdf, Commit::RenderPdf { pdf_sha256 }) => DraftEmail { pdf_sha256 },
            (DraftEmail { pdf_sha256 }, Commit::DraftEmail(drafts)) => {
                let draft = Draft {
                    pdf_sha256,
                    total_minor: self.expected_total_minor,
                };
                if *drafts.entry(self.key).or_insert(draft) != draft {
                    return Err(ResumeError::DraftConflict);
                }
                Completed { pdf_sha256 }
            }
            (Completed { .. }, _)
            | (_, Commit::GatherData)
            | (RenderPdf | DraftEmail { .. }, Commit::ComputeTotals(_))
            | (DraftEmail { .. }, Commit::RenderPdf { .. }) => next,
            _ => return Err(ResumeError::OutOfOrder),
        };
        Ok(self.next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: ReportKey = ReportKey {
        tenant_id: 7,
        period_yyyymm: 202612,
        source_snapshot_sha256: [1; 32],
    };
    const PDF: [u8; 32] = [2; 32];

    fn ready_to_render() -> Result<Checkpoint, ResumeError> {
        let mut checkpoint = Checkpoint::new(KEY, 975)?;
        assert_eq!(checkpoint.resume(KEY)?, Stage::GatherData);
        assert_eq!(
            checkpoint.commit(KEY, Commit::GatherData)?,
            Stage::ComputeTotals
        );
        assert_eq!(
            checkpoint.commit(KEY, Commit::ComputeTotals(&[1000, -25]))?,
            Stage::RenderPdf
        );
        Ok(checkpoint)
    }

    #[test]
    fn interrupted_run_restores_first_missing_stage() -> Result<(), ResumeError> {
        let saved = serde_json::to_vec(&ready_to_render()?).unwrap();
        let mut restored: Checkpoint = serde_json::from_slice(&saved).unwrap();
        assert_eq!(restored.resume(KEY)?, Stage::RenderPdf);
        assert_eq!(restored.commit(KEY, Commit::GatherData)?, Stage::RenderPdf);
        assert_eq!(
            restored.commit(KEY, Commit::ComputeTotals(&[i64::MAX, 1]))?,
            Stage::RenderPdf
        );
        let pending = Stage::DraftEmail { pdf_sha256: PDF };
        assert_eq!(
            restored.commit(KEY, Commit::RenderPdf { pdf_sha256: PDF })?,
            pending
        );
        assert_eq!(
            restored.commit(
                KEY,
                Commit::RenderPdf {
                    pdf_sha256: [3; 32]
                }
            )?,
            pending
        );
        Ok(())
    }

    #[test]
    fn lost_acknowledgement_and_retries_keep_one_draft() -> Result<(), ResumeError> {
        let mut checkpoint = ready_to_render()?;
        checkpoint.commit(KEY, Commit::RenderPdf { pdf_sha256: PDF })?;
        let mut stale = checkpoint.clone();
        let mut drafts = DraftStore::new();
        let done = Stage::Completed { pdf_sha256: PDF };
        assert_eq!(
            checkpoint.commit(KEY, Commit::DraftEmail(&mut drafts))?,
            done
        );
        // The draft survived, but the completion checkpoint was lost.
        assert_eq!(stale.commit(KEY, Commit::DraftEmail(&mut drafts))?, done);
        assert_eq!(stale.resume(KEY)?, done);
        assert_eq!(stale.commit(KEY, Commit::DraftEmail(&mut drafts))?, done);
        assert_eq!(drafts.len(), 1);
        assert_eq!(
            drafts.get(&KEY),
            Some(&Draft {
                pdf_sha256: PDF,
                total_minor: 975
            })
        );
        Ok(())
    }

    #[test]
    fn existing_draft_with_another_pdf_is_never_overwritten() -> Result<(), ResumeError> {
        let mut checkpoint = ready_to_render()?;
        let pending = checkpoint.commit(KEY, Commit::RenderPdf { pdf_sha256: PDF })?;
        let existing = Draft {
            pdf_sha256: [3; 32],
            total_minor: 975,
        };
        let mut drafts = DraftStore::from([(KEY, existing)]);
        assert_eq!(
            checkpoint.commit(KEY, Commit::DraftEmail(&mut drafts)),
            Err(ResumeError::DraftConflict)
        );
        assert_eq!(checkpoint.resume(KEY)?, pending);
        assert_eq!(drafts.get(&KEY), Some(&existing));
        Ok(())
    }

    #[test]
    fn binding_checks_precede_draft_creation_and_completed_replay() -> Result<(), ResumeError> {
        let mut checkpoint = ready_to_render()?;
        let pending = checkpoint.commit(KEY, Commit::RenderPdf { pdf_sha256: PDF })?;
        let mut drafts = DraftStore::new();
        let changes = [
            (
                ReportKey {
                    tenant_id: 8,
                    ..KEY
                },
                ResumeError::TenantMismatch,
            ),
            (
                ReportKey {
                    period_yyyymm: 202701,
                    ..KEY
                },
                ResumeError::PeriodMismatch,
            ),
            (
                ReportKey {
                    source_snapshot_sha256: [9; 32],
                    ..KEY
                },
                ResumeError::SnapshotDrift,
            ),
        ];
        for (changed, error) in changes {
            assert_eq!(checkpoint.resume(changed), Err(error));
            assert_eq!(
                checkpoint.commit(changed, Commit::DraftEmail(&mut drafts)),
                Err(error)
            );
            assert_eq!(checkpoint.resume(KEY)?, pending);
            assert!(drafts.is_empty());
        }
        checkpoint.commit(KEY, Commit::DraftEmail(&mut drafts))?;
        for (changed, error) in changes {
            assert_eq!(checkpoint.resume(changed), Err(error));
        }
        Ok(())
    }

    #[test]
    fn totals_must_match_exactly_without_overflow_or_skipping() -> Result<(), ResumeError> {
        let mut checkpoint = Checkpoint::new(KEY, 975)?;
        checkpoint.commit(KEY, Commit::GatherData)?;
        assert_eq!(
            checkpoint.commit(KEY, Commit::RenderPdf { pdf_sha256: PDF }),
            Err(ResumeError::OutOfOrder)
        );
        for (amounts, error) in [
            ([1000, -24], ResumeError::TotalMismatch),
            ([i64::MAX, 1], ResumeError::TotalOverflow),
            ([i64::MIN, -1], ResumeError::TotalOverflow),
        ] {
            assert_eq!(
                checkpoint.commit(KEY, Commit::ComputeTotals(&amounts)),
                Err(error)
            );
            assert_eq!(checkpoint.resume(KEY)?, Stage::ComputeTotals);
        }
        assert_eq!(
            checkpoint.commit(KEY, Commit::ComputeTotals(&[975]))?,
            Stage::RenderPdf
        );
        Ok(())
    }

    #[test]
    fn restored_draft_stage_requires_the_exact_checked_total() -> Result<(), ResumeError> {
        let mut checkpoint = ready_to_render()?;
        checkpoint.commit(KEY, Commit::RenderPdf { pdf_sha256: PDF })?;
        let mut drafts = DraftStore::new();
        for saved in [None, Some(974)] {
            checkpoint.checked_total_minor = saved;
            assert_eq!(checkpoint.resume(KEY), Err(ResumeError::TotalMismatch));
            assert_eq!(
                checkpoint.commit(KEY, Commit::DraftEmail(&mut drafts)),
                Err(ResumeError::TotalMismatch)
            );
            assert!(drafts.is_empty());
        }
        Ok(())
    }

    #[test]
    fn invalid_tenant_or_period_cannot_start() {
        assert_eq!(
            Checkpoint::new(
                ReportKey {
                    tenant_id: 0,
                    ..KEY
                },
                0
            ),
            Err(ResumeError::InvalidTenant)
        );
        for period_yyyymm in [20260, 202600, 202613, 1000001] {
            assert_eq!(
                Checkpoint::new(
                    ReportKey {
                        period_yyyymm,
                        ..KEY
                    },
                    0
                ),
                Err(ResumeError::InvalidPeriod)
            );
        }
    }
}
