//! J04 Stage A (#1013). Project the host's current evidence snapshot in memory.
//! No material, URLs, free-form notes or reviewer identities enter the report.
#![forbid(unsafe_code)]

use crate::collab_evidence_ledger::{Decision, Review};
use setjoin_authz::principals::AdminPrincipal;
use setjoin_contracts::ids::{ActorId, Generation, ReferenceId};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_ROWS: usize = 128;
pub const MAX_KEY_BYTES: usize = 64;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Trusted, live tenant-wide J04 read grant. Never derive this from a request.
#[derive(Clone, Copy)]
pub struct ReportGrant {
    pub actor: ActorId,
    pub generation: Generation,
    pub tenant_id: i64,
}

/// Exact, case-sensitive catalog keys, separate from localized display names.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Scope<'a> {
    pub tenant_id: i64,
    pub app: &'a str,
    pub platform: &'a str,
    pub version: &'a str,
    pub workflow: &'a str,
}

impl Scope<'_> {
    fn validate(&self, tenant_id: i64) -> Result<(), Error> {
        if self.tenant_id != tenant_id {
            return Err(Error::Denied);
        }
        for key in [self.app, self.platform, self.version, self.workflow] {
            if !(1..=MAX_KEY_BYTES).contains(&key.len())
                || !key.starts_with(|c: char| c.is_ascii_alphanumeric())
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(Error::InvalidScope);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Expectation {
    BusinessOutcomeAchieved,
    FileRoundTripPreserved,
    LegacyClientCompatible,
    PermissionsPreserved,
    HistoryPreserved,
}

const COLUMNS: [Expectation; 5] = [
    Expectation::BusinessOutcomeAchieved,
    Expectation::FileRoundTripPreserved,
    Expectation::LegacyClientCompatible,
    Expectation::PermissionsPreserved,
    Expectation::HistoryPreserved,
];

/// Actual result relative to the column's expectation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    Met,
    Partial,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    WorkflowRun(Observation),
    Installation,
    DesktopCapability,
    Screenshot,
    SimulatedUi,
}

/// One host-verified receipt per column, including its current review and
/// withdrawal state. An exception can only restrict the claim.
#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub scope: Scope<'a>,
    pub expected: Expectation,
    pub receipt: ReferenceId,
    pub source: Source,
    pub submitter: ActorId,
    pub observed_at: i64,
    pub expires_at: i64,
    pub withdrawn: bool,
    pub review: Option<Review>,
    pub exception_until: Option<i64>,
}

/// The requested catalog scope is independent of any receipts found for it.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub scope: Scope<'a>,
    pub evidence: &'a [Evidence<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PendingReason {
    MissingEvidence,
    Withdrawn,
    Expired,
    VersionChanged,
    ExceptionExpired,
    InsufficientSource,
    MissingApproval,
    SelfReview,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Conclusion {
    Available,
    RestrictedByDifference,
    RestrictedByException,
    Pending(PendingReason),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Basis {
    /// Locator only. Resolving it requires a separate authorization check.
    pub receipt: ReferenceId,
    pub source: Source,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Finding {
    pub expected: Expectation,
    pub basis: Option<Basis>,
    pub conclusion: Conclusion,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Row<'a> {
    pub scope: Scope<'a>,
    pub columns: [Finding; 5],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    InvalidScope,
    InvalidTime,
    InvalidSize,
    DuplicateScope,
    DuplicateColumn,
    DuplicateReceipt,
}

impl Evidence<'_> {
    fn validate(&self, target: Scope<'_>, now: i64) -> Result<(), Error> {
        self.scope.validate(target.tenant_id)?;
        // Only version drift is reportable. Never attach a foreign locator.
        if self.scope.app != target.app
            || self.scope.platform != target.platform
            || self.scope.workflow != target.workflow
        {
            return Err(Error::InvalidScope);
        }
        if !(0..=now).contains(&self.observed_at)
            || self.expires_at <= self.observed_at
            || self.expires_at > MAX_UNIX_SECONDS
            || self
                .exception_until
                .is_some_and(|end| !(1..=MAX_UNIX_SECONDS).contains(&end))
            || self.review.is_some_and(|r| {
                !(self.observed_at..=now).contains(&r.reviewed_at)
                    || r.reviewed_at >= self.expires_at
            })
        {
            return Err(Error::InvalidTime);
        }
        Ok(())
    }

    fn conclusion(&self, version: &str, now: i64) -> Conclusion {
        use Conclusion::Pending;
        use PendingReason::*;

        if self.withdrawn {
            return Pending(Withdrawn);
        }
        if now >= self.expires_at {
            return Pending(Expired);
        }
        if self.scope.version != version {
            return Pending(VersionChanged);
        }
        if self.exception_until.is_some_and(|end| now >= end) {
            return Pending(ExceptionExpired);
        }
        let Source::WorkflowRun(actual) = self.source else {
            return Pending(InsufficientSource);
        };
        let Some(review) = self.review else {
            return Pending(MissingApproval);
        };
        if review.reviewer == self.submitter {
            return Pending(SelfReview);
        }
        if review.decision != Decision::Approve {
            return Pending(Rejected);
        }
        if self.exception_until.is_some() {
            Conclusion::RestrictedByException
        } else if actual != Observation::Met {
            Conclusion::RestrictedByDifference
        } else {
            Conclusion::Available
        }
    }
}

/// Supply the complete current snapshots and trusted Unix seconds on each read.
/// Return all requested rows in order or no report at all.
pub fn report<'a>(
    admin: &AdminPrincipal,
    grant: Option<ReportGrant>,
    snapshots: &[Snapshot<'a>],
    now: i64,
) -> Result<Vec<Row<'a>>, Error> {
    let viewer = (admin.is_unconfined() && admin.enforced_domain_scope().is_none())
        .then_some((admin.actor(), admin.generation()));
    project(viewer, grant, snapshots, now)
}

fn project<'a>(
    viewer: Option<(ActorId, Generation)>,
    grant: Option<ReportGrant>,
    snapshots: &[Snapshot<'a>],
    now: i64,
) -> Result<Vec<Row<'a>>, Error> {
    let grant = grant.ok_or(Error::Denied)?;
    if grant.tenant_id <= 0 || viewer != Some((grant.actor, grant.generation)) {
        return Err(Error::Denied);
    }
    if !(1..=MAX_ROWS).contains(&snapshots.len()) {
        return Err(Error::InvalidSize);
    }
    if !(0..=MAX_UNIX_SECONDS).contains(&now) {
        return Err(Error::InvalidTime);
    }

    let mut scopes = BTreeSet::new();
    let mut receipts = BTreeSet::new();
    let mut rows = Vec::with_capacity(snapshots.len());
    for snapshot in snapshots {
        let scope = snapshot.scope;
        scope.validate(grant.tenant_id)?;
        if !scopes.insert(scope) {
            return Err(Error::DuplicateScope);
        }
        if snapshot.evidence.len() > COLUMNS.len() {
            return Err(Error::InvalidSize);
        }
        // Reject ambiguous snapshots instead of choosing a convenient older pass.
        let mut evidence = BTreeMap::new();
        for item in snapshot.evidence {
            item.validate(scope, now)?;
            if evidence.insert(item.expected, item).is_some() {
                return Err(Error::DuplicateColumn);
            }
            if !receipts.insert(item.receipt) {
                return Err(Error::DuplicateReceipt);
            }
        }
        let columns = COLUMNS.map(|expected| {
            let item = evidence.get(&expected);
            Finding {
                expected,
                basis: item.map(|e| Basis {
                    receipt: e.receipt,
                    source: e.source,
                }),
                conclusion: item.map_or(Conclusion::Pending(PendingReason::MissingEvidence), |e| {
                    e.conclusion(scope.version, now)
                }),
            }
        });
        rows.push(Row { scope, columns });
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Conclusion::*;
    use Expectation::*;
    use PendingReason::*;

    const TARGET: Scope<'static> = Scope {
        tenant_id: 7,
        app: "WordSet",
        platform: "windows",
        version: "2.1",
        workflow: "review",
    };

    fn grant() -> ReportGrant {
        ReportGrant {
            actor: ActorId::new(10).unwrap(),
            generation: Generation(3),
            tenant_id: TARGET.tenant_id,
        }
    }

    fn review() -> Review {
        Review {
            reviewer: ActorId::new(20).unwrap(),
            decision: Decision::Approve,
            reviewed_at: 15,
        }
    }

    fn run(id: i64, expected: Expectation) -> Evidence<'static> {
        Evidence {
            scope: TARGET,
            expected,
            receipt: ReferenceId::new(id).unwrap(),
            source: Source::WorkflowRun(Observation::Met),
            submitter: ActorId::new(30).unwrap(),
            observed_at: 10,
            expires_at: 100,
            withdrawn: false,
            review: Some(review()),
            exception_until: None,
        }
    }

    fn snapshot<'a>(evidence: &'a [Evidence<'a>]) -> Snapshot<'a> {
        Snapshot {
            scope: TARGET,
            evidence,
        }
    }

    fn view<'a>(rows: &[Snapshot<'a>], now: i64) -> Result<Vec<Row<'a>>, Error> {
        let g = grant();
        project(Some((g.actor, g.generation)), Some(g), rows, now)
    }

    fn business(item: Evidence<'static>, now: i64) -> Conclusion {
        let evidence = [item];
        let rows = view(&[snapshot(&evidence)], now).unwrap();
        let [first, ..] = rows.first().unwrap().columns;
        first.conclusion
    }

    #[test]
    fn projects_independent_columns_in_catalog_order_across_apps() {
        let other = Scope {
            app: "GridSet",
            ..TARGET
        };
        let other_run = [Evidence {
            scope: other,
            ..run(5, BusinessOutcomeAchieved)
        }];
        let evidence = [
            Evidence {
                withdrawn: true,
                ..run(4, HistoryPreserved)
            },
            Evidence {
                source: Source::WorkflowRun(Observation::Partial),
                ..run(2, FileRoundTripPreserved)
            },
            run(1, BusinessOutcomeAchieved),
            Evidence {
                source: Source::WorkflowRun(Observation::Failed),
                ..run(3, PermissionsPreserved)
            },
        ];
        let rows = view(
            &[
                snapshot(&evidence),
                Snapshot {
                    scope: other,
                    evidence: &other_run,
                },
            ],
            20,
        )
        .unwrap();
        let [word, grid]: [Row<'_>; 2] = rows.try_into().unwrap();
        assert_eq!((word.scope, grid.scope), (TARGET, other));
        let [business, file, legacy, permissions, history] = word.columns;
        assert_eq!(business.conclusion, Available);
        assert_eq!(
            file,
            Finding {
                expected: FileRoundTripPreserved,
                basis: Some(Basis {
                    receipt: ReferenceId::new(2).unwrap(),
                    source: Source::WorkflowRun(Observation::Partial),
                }),
                conclusion: RestrictedByDifference,
            }
        );
        assert_eq!(
            legacy,
            Finding {
                expected: LegacyClientCompatible,
                basis: None,
                conclusion: Pending(MissingEvidence),
            }
        );
        assert_eq!(permissions.conclusion, RestrictedByDifference);
        assert_eq!(history.conclusion, Pending(Withdrawn));
        let [grid_business, rest @ ..] = grid.columns;
        assert_eq!(grid_business.conclusion, Available);
        assert_ne!(grid_business.basis, business.basis);
        assert!(rest
            .iter()
            .all(|f| f.conclusion == Pending(MissingEvidence) && f.basis.is_none()));
    }

    #[test]
    fn a_complete_version_does_not_fill_gaps_in_another_version() {
        let evidence = [
            run(1, BusinessOutcomeAchieved),
            run(2, FileRoundTripPreserved),
            run(3, LegacyClientCompatible),
            run(4, PermissionsPreserved),
            run(5, HistoryPreserved),
        ];
        let next = Snapshot {
            scope: Scope {
                version: "2.2",
                ..TARGET
            },
            evidence: &[],
        };
        let rows = view(&[snapshot(&evidence), next], 20).unwrap();
        let [current, newer]: [Row<'_>; 2] = rows.try_into().unwrap();
        assert!(current.columns.iter().all(|f| f.conclusion == Available));
        assert!(newer
            .columns
            .iter()
            .all(|f| f.conclusion == Pending(MissingEvidence) && f.basis.is_none()));
    }

    #[test]
    fn invalidates_at_exclusive_deadlines_and_on_withdrawal_or_version_change() {
        let mut item = run(1, BusinessOutcomeAchieved);
        assert_eq!(business(item, 99), Available);
        assert_eq!(business(item, 100), Pending(Expired));
        item.exception_until = Some(40);
        assert_eq!(business(item, 39), RestrictedByException);
        assert_eq!(business(item, 40), Pending(ExceptionExpired));
        item.exception_until = None;
        item.scope.version = "2.10";
        assert_eq!(business(item, 20), Pending(VersionChanged));
        item.scope = TARGET;
        item.withdrawn = true;
        assert_eq!(business(item, 20), Pending(Withdrawn));
    }

    #[test]
    fn requires_an_independently_approved_workflow_run() {
        let mut item = run(1, BusinessOutcomeAchieved);
        item.review = None;
        assert_eq!(business(item, 20), Pending(MissingApproval));
        item.review = Some(Review {
            reviewer: item.submitter,
            ..review()
        });
        assert_eq!(business(item, 20), Pending(SelfReview));
        item.review = Some(Review {
            decision: Decision::Reject,
            ..review()
        });
        assert_eq!(business(item, 20), Pending(Rejected));
        item.review = Some(review());
        for source in [
            Source::Installation,
            Source::DesktopCapability,
            Source::Screenshot,
            Source::SimulatedUi,
        ] {
            item.source = source;
            assert_eq!(business(item, 20), Pending(InsufficientSource));
        }
    }

    #[test]
    fn denies_before_inspection_and_never_returns_a_partial_report() {
        let g = grant();
        let viewer = Some((g.actor, g.generation));
        assert_eq!(project(viewer, None, &[], -1), Err(Error::Denied));
        let item = run(1, BusinessOutcomeAchieved);
        for unauthorized in [
            None,
            Some((item.submitter, g.generation)),
            Some((g.actor, Generation(4))),
        ] {
            assert_eq!(
                project(unauthorized, Some(g), &[snapshot(&[item])], 20),
                Err(Error::Denied)
            );
        }
        let foreign = Scope {
            tenant_id: 8,
            ..TARGET
        };
        let other = Snapshot {
            scope: foreign,
            evidence: &[],
        };
        assert_eq!(view(&[snapshot(&[item]), other], 20), Err(Error::Denied));
        let foreign_item = Evidence {
            scope: foreign,
            ..item
        };
        assert_eq!(view(&[snapshot(&[foreign_item])], 20), Err(Error::Denied));
        for scope in [
            Scope {
                app: "GridSet",
                ..TARGET
            },
            Scope {
                platform: "linux",
                ..TARGET
            },
            Scope {
                workflow: "export",
                ..TARGET
            },
        ] {
            assert_eq!(
                view(&[snapshot(&[Evidence { scope, ..item }])], 20),
                Err(Error::InvalidScope)
            );
        }
    }

    #[test]
    fn rejects_ambiguous_or_oversized_snapshots() {
        let item = run(1, BusinessOutcomeAchieved);
        let withdrawn = Evidence {
            withdrawn: true,
            ..run(2, BusinessOutcomeAchieved)
        };
        for pair in [[item, withdrawn], [withdrawn, item]] {
            assert_eq!(view(&[snapshot(&pair)], 20), Err(Error::DuplicateColumn));
        }
        assert_eq!(
            view(&[snapshot(&[item, run(1, HistoryPreserved)])], 20),
            Err(Error::DuplicateReceipt)
        );
        assert_eq!(view(&[snapshot(&[]); 2], 20), Err(Error::DuplicateScope));
        assert_eq!(view(&[snapshot(&[item; 6])], 20), Err(Error::InvalidSize));
        assert_eq!(
            view(&[snapshot(&[]); MAX_ROWS + 1], 20),
            Err(Error::InvalidSize)
        );
        assert_eq!(view(&[], 20), Err(Error::InvalidSize));
    }

    #[test]
    fn rejects_invalid_keys_and_impossible_timestamps() {
        let long = "x".repeat(MAX_KEY_BYTES + 1);
        for workflow in ["", "*", "raw/path", "bad\nkey", &long] {
            let scope = Scope { workflow, ..TARGET };
            assert_eq!(
                view(
                    &[Snapshot {
                        scope,
                        evidence: &[]
                    }],
                    20
                ),
                Err(Error::InvalidScope)
            );
        }
        let item = run(1, BusinessOutcomeAchieved);
        for invalid in [
            Evidence {
                observed_at: -1,
                ..item
            },
            Evidence {
                observed_at: 21,
                ..item
            },
            Evidence {
                expires_at: 10,
                ..item
            },
            Evidence {
                expires_at: i64::MAX,
                ..item
            },
            Evidence {
                exception_until: Some(-1),
                ..item
            },
            Evidence {
                review: Some(Review {
                    reviewed_at: 9,
                    ..review()
                }),
                ..item
            },
            Evidence {
                review: Some(Review {
                    reviewed_at: 21,
                    ..review()
                }),
                ..item
            },
        ] {
            assert_eq!(view(&[snapshot(&[invalid])], 20), Err(Error::InvalidTime));
        }
        for now in [-1, i64::MAX] {
            assert_eq!(view(&[snapshot(&[])], now), Err(Error::InvalidTime));
        }
    }
}
