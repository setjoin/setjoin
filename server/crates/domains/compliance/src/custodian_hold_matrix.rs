//! Sparse eDiscovery assignments from one complete, authorized tenant snapshot.
//! Supply verified hold states, including only committed releases. A search hold
//! counts against its location even when item membership is unknown.
//!
//! Only summaries and errors are for logging. On error or unresolved references,
//! retain protection. Previews confer no authority to release or delete. The
//! caller owns approvals, audit and rechecking the snapshot at commit time.
#![forbid(unsafe_code)]

/// Inclusive limit on each input slice, including historical and duplicate rows.
/// Each assignment produces one row, with no custodian by case expansion.
pub const MAX_ROWS: usize = 4096;

#[derive(Clone, Copy)]
pub struct Custodian {
    pub tenant_id: i64,
    pub custodian_id: i64,
}

/// A shared location has one directory link per authorized custodian.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct LocationLink {
    pub tenant_id: i64,
    pub location_id: i64,
    pub custodian_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum HoldState {
    Active,
    Released,
}

/// As in eDiscovery hold bindings, a hold ID identifies a single scope and
/// remains reserved after release. A case may have many holds at one location.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Assignment {
    pub tenant_id: i64,
    pub hold_id: i64,
    pub case_id: i64,
    pub custodian_id: i64,
    pub location_id: i64,
    pub state: HoldState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocationReference {
    Linked,
    Missing,
    OtherCustodian,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Row {
    pub assignment: Assignment,
    pub missing_custodian: bool,
    pub location: LocationReference,
}

impl Row {
    pub fn is_orphan(&self) -> bool {
        self.missing_custodian || self.location != LocationReference::Linked
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub assignments: usize,
    pub active_assignments: usize,
    /// A row missing both references counts once.
    pub orphan_assignments: usize,
    pub orphan_links: usize,
    /// Distinct active cases determine overlap, even across custodians.
    pub multi_case_locations: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct LocationCoverage {
    pub location_id: i64,
    pub active_holds: usize,
    pub active_cases: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ReleaseImpact {
    pub holds_to_release: usize,
    pub remaining: LocationCoverage,
}

impl ReleaseImpact {
    /// Another case still protects this location. A false result says nothing
    /// about retention policies or holds outside this eDiscovery snapshot.
    #[must_use]
    pub fn must_retain(&self) -> bool {
        self.remaining.active_holds != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TooManyRows,
    TenantMismatch,
    InvalidId,
    DuplicateCustodian,
    DuplicateLink,
    DuplicateHold,
    AllocationFailed,
    UnresolvedReferences,
    NoActiveHold,
}

pub struct Matrix {
    tenant_id: i64,
    rows: Vec<Row>,
    orphan_links: Vec<LocationLink>,
}

fn reserved<T>(capacity: usize) -> Result<Vec<T>, Error> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(capacity)
        .map_err(|_| Error::AllocationFailed)?;
    Ok(values)
}

impl Matrix {
    /// Bind every record to the authenticated tenant before joining by ID.
    /// Broken references stay visible for repair and block all release previews.
    pub fn build(
        tenant_id: i64,
        custodians: &[Custodian],
        links: &[LocationLink],
        assignments: &[Assignment],
    ) -> Result<Self, Error> {
        if custodians.len() > MAX_ROWS || links.len() > MAX_ROWS || assignments.len() > MAX_ROWS {
            return Err(Error::TooManyRows);
        }
        if tenant_id <= 0
            || custodians.iter().any(|c| c.tenant_id != tenant_id)
            || links.iter().any(|l| l.tenant_id != tenant_id)
            || assignments.iter().any(|a| a.tenant_id != tenant_id)
        {
            return Err(Error::TenantMismatch);
        }
        if custodians.iter().any(|c| c.custodian_id <= 0)
            || links
                .iter()
                .any(|l| l.location_id <= 0 || l.custodian_id <= 0)
            || assignments.iter().any(|a| {
                a.hold_id <= 0 || a.case_id <= 0 || a.custodian_id <= 0 || a.location_id <= 0
            })
        {
            return Err(Error::InvalidId);
        }

        let mut ids = reserved(custodians.len())?;
        ids.extend(custodians.iter().map(|c| c.custodian_id));
        ids.sort_unstable();
        ids.dedup();
        if ids.len() != custodians.len() {
            return Err(Error::DuplicateCustodian);
        }
        let mut directory = reserved(links.len())?;
        directory.extend_from_slice(links);
        directory.sort_unstable_by_key(|l| (l.location_id, l.custodian_id));
        directory.dedup();
        if directory.len() != links.len() {
            return Err(Error::DuplicateLink);
        }

        let mut rows = reserved(assignments.len())?;
        for &assignment in assignments {
            let key = (assignment.location_id, assignment.custodian_id);
            let location = if directory
                .binary_search_by_key(&key, |l| (l.location_id, l.custodian_id))
                .is_ok()
            {
                LocationReference::Linked
            } else if directory
                .binary_search_by_key(&assignment.location_id, |l| l.location_id)
                .is_ok()
            {
                LocationReference::OtherCustodian
            } else {
                LocationReference::Missing
            };
            rows.push(Row {
                assignment,
                missing_custodian: ids.binary_search(&assignment.custodian_id).is_err(),
                location,
            });
        }
        rows.sort_unstable_by_key(|r| r.assignment.hold_id);
        rows.dedup_by_key(|r| r.assignment.hold_id);
        if rows.len() != assignments.len() {
            return Err(Error::DuplicateHold);
        }
        rows.sort_unstable_by_key(|r| {
            let a = r.assignment;
            (a.location_id, a.case_id, a.custodian_id, a.hold_id)
        });
        directory.retain(|l| ids.binary_search(&l.custodian_id).is_err());
        Ok(Self {
            tenant_id,
            rows,
            orphan_links: directory,
        })
    }

    /// Ordered by location, case, custodian and hold, including released rows.
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// Directory links missing a custodian, even if no hold references them.
    pub fn orphan_links(&self) -> &[LocationLink] {
        &self.orphan_links
    }

    fn by_location(&self) -> impl Iterator<Item = (i64, &[Row])> {
        self.rows
            .chunk_by(|a, b| a.assignment.location_id == b.assignment.location_id)
            .filter_map(|rows| Some((rows.first()?.assignment.location_id, rows)))
    }

    /// Counts include unresolved assignments so missing references cannot
    /// make an active hold disappear from the report.
    pub fn summary(&self) -> Summary {
        Summary {
            assignments: self.rows.len(),
            active_assignments: self
                .rows
                .iter()
                .filter(|r| r.assignment.state == HoldState::Active)
                .count(),
            orphan_assignments: self.rows.iter().filter(|r| r.is_orphan()).count(),
            orphan_links: self.orphan_links.len(),
            multi_case_locations: self
                .by_location()
                .filter(|(_, rows)| active_cases(rows, None) > 1)
                .count(),
        }
    }

    fn check_references(&self) -> Result<(), Error> {
        if !self.orphan_links.is_empty() || self.rows.iter().any(Row::is_orphan) {
            return Err(Error::UnresolvedReferences);
        }
        Ok(())
    }

    /// One entry per assigned location, including those with only past holds.
    pub fn coverage(&self) -> Result<impl Iterator<Item = LocationCoverage> + '_, Error> {
        self.check_references()?;
        Ok(self
            .by_location()
            .map(|(id, rows)| location_coverage(id, rows, None)))
    }

    /// Project only locations affected by this case, in ascending location order.
    /// Every active hold from every other case survives. No state is changed.
    pub fn preview_case_release(
        &self,
        tenant_id: i64,
        case_id: i64,
    ) -> Result<Vec<ReleaseImpact>, Error> {
        if tenant_id != self.tenant_id {
            return Err(Error::TenantMismatch);
        }
        if case_id <= 0 {
            return Err(Error::InvalidId);
        }
        self.check_references()?;
        let mut impacts = reserved(self.rows.len())?;
        for (id, rows) in self.by_location() {
            let holds_to_release = rows
                .iter()
                .filter(|r| {
                    r.assignment.case_id == case_id && r.assignment.state == HoldState::Active
                })
                .count();
            if holds_to_release > 0 {
                impacts.push(ReleaseImpact {
                    holds_to_release,
                    remaining: location_coverage(id, rows, Some(case_id)),
                });
            }
        }
        if impacts.is_empty() {
            return Err(Error::NoActiveHold);
        }
        Ok(impacts)
    }
}

fn active(row: &Row, excluded_case: Option<i64>) -> bool {
    row.assignment.state == HoldState::Active && Some(row.assignment.case_id) != excluded_case
}

fn active_cases(rows: &[Row], excluded_case: Option<i64>) -> usize {
    rows.chunk_by(|a, b| a.assignment.case_id == b.assignment.case_id)
        .filter(|case| case.iter().any(|r| active(r, excluded_case)))
        .count()
}

fn location_coverage(
    location_id: i64,
    rows: &[Row],
    excluded_case: Option<i64>,
) -> LocationCoverage {
    LocationCoverage {
        location_id,
        active_holds: rows.iter().filter(|r| active(r, excluded_case)).count(),
        active_cases: active_cases(rows, excluded_case),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: i64 = 11001;
    const ALICE: Custodian = Custodian {
        tenant_id: TENANT,
        custodian_id: 22001,
    };
    const BOB: Custodian = Custodian {
        custodian_id: 22002,
        ..ALICE
    };
    const MAIL: LocationLink = LocationLink {
        tenant_id: TENANT,
        location_id: 33001,
        custodian_id: ALICE.custodian_id,
    };
    const SHARED: LocationLink = LocationLink {
        custodian_id: BOB.custodian_id,
        ..MAIL
    };
    const ARCHIVE: LocationLink = LocationLink {
        location_id: 33002,
        ..MAIL
    };
    const FIRST: Assignment = Assignment {
        tenant_id: TENANT,
        hold_id: 44001,
        case_id: 55001,
        custodian_id: ALICE.custodian_id,
        location_id: MAIL.location_id,
        state: HoldState::Active,
    };
    const SECOND: Assignment = Assignment {
        hold_id: 44002,
        case_id: 55002,
        ..FIRST
    };
    const PAST: Assignment = Assignment {
        hold_id: 44003,
        case_id: 55003,
        state: HoldState::Released,
        ..FIRST
    };

    fn build(assignments: &[Assignment]) -> Result<Matrix, Error> {
        Matrix::build(TENANT, &[ALICE, BOB], &[MAIL, SHARED, ARCHIVE], assignments)
    }

    #[test]
    fn release_is_case_specific_across_shared_and_exclusive_locations() -> Result<(), Error> {
        let shared = Assignment {
            hold_id: 44004,
            custodian_id: BOB.custodian_id,
            ..SECOND
        };
        let archive = Assignment {
            hold_id: 44005,
            location_id: ARCHIVE.location_id,
            ..FIRST
        };
        let other = Assignment {
            hold_id: 44006,
            case_id: 55004,
            custodian_id: BOB.custodian_id,
            ..FIRST
        };
        let matrix = build(&[archive, shared, PAST, other, FIRST, SECOND])?;
        let before = matrix.coverage()?.collect::<Vec<_>>();
        assert!(
            before
                == [
                    LocationCoverage {
                        location_id: MAIL.location_id,
                        active_holds: 4,
                        active_cases: 3
                    },
                    LocationCoverage {
                        location_id: ARCHIVE.location_id,
                        active_holds: 1,
                        active_cases: 1
                    },
                ]
        );
        let impacts = matrix.preview_case_release(TENANT, FIRST.case_id)?;
        assert!(impacts
            .iter()
            .map(ReleaseImpact::must_retain)
            .eq([true, false]));
        assert!(
            impacts
                == [
                    ReleaseImpact {
                        holds_to_release: 1,
                        remaining: LocationCoverage {
                            location_id: MAIL.location_id,
                            active_holds: 3,
                            active_cases: 2
                        },
                    },
                    ReleaseImpact {
                        holds_to_release: 1,
                        remaining: LocationCoverage {
                            location_id: ARCHIVE.location_id,
                            active_holds: 0,
                            active_cases: 0
                        },
                    },
                ]
        );
        assert!(
            matrix.preview_case_release(TENANT, SECOND.case_id)?
                == [ReleaseImpact {
                    holds_to_release: 2,
                    remaining: LocationCoverage {
                        location_id: MAIL.location_id,
                        active_holds: 2,
                        active_cases: 2
                    },
                }]
        );
        assert!(matrix.coverage()?.eq(before));
        assert_eq!(matrix.summary().multi_case_locations, 1);
        Ok(())
    }

    #[test]
    fn released_history_never_cancels_a_different_case() -> Result<(), Error> {
        let released = Assignment {
            state: HoldState::Released,
            ..FIRST
        };
        let history = Assignment {
            location_id: ARCHIVE.location_id,
            ..PAST
        };
        let matrix = build(&[released, SECOND, history])?;
        assert!(matrix.coverage()?.eq([
            LocationCoverage {
                location_id: MAIL.location_id,
                active_holds: 1,
                active_cases: 1
            },
            LocationCoverage {
                location_id: ARCHIVE.location_id,
                active_holds: 0,
                active_cases: 0
            },
        ]));
        for case in [FIRST.case_id, PAST.case_id, i64::MAX] {
            assert_eq!(
                matrix.preview_case_release(TENANT, case).err(),
                Some(Error::NoActiveHold)
            );
        }
        assert_eq!(
            matrix.preview_case_release(TENANT, 0).err(),
            Some(Error::InvalidId)
        );
        assert_eq!(
            build(&[])?
                .preview_case_release(TENANT, FIRST.case_id)
                .err(),
            Some(Error::NoActiveHold)
        );
        Ok(())
    }

    #[test]
    fn orphan_diagnostics_are_complete_and_block_even_unrelated_previews() -> Result<(), Error> {
        let missing_owner = Assignment {
            custodian_id: 22003,
            ..SECOND
        };
        let missing_location = Assignment {
            hold_id: 44004,
            location_id: 33003,
            ..FIRST
        };
        let missing_both = Assignment {
            hold_id: 44005,
            location_id: 33003,
            ..missing_owner
        };
        let mismatched = Assignment {
            custodian_id: BOB.custodian_id,
            ..PAST
        };
        let dangling = LocationLink {
            custodian_id: missing_owner.custodian_id,
            ..MAIL
        };
        let matrix = Matrix::build(
            TENANT,
            &[ALICE, BOB],
            &[MAIL, dangling],
            &[
                missing_location,
                missing_both,
                mismatched,
                missing_owner,
                FIRST,
            ],
        )?;
        assert!(matrix.orphan_links() == [dangling]);
        let findings = matrix
            .rows()
            .iter()
            .map(|r| (r.missing_custodian, r.location))
            .collect::<Vec<_>>();
        use LocationReference::*;
        assert_eq!(
            findings,
            [
                (false, Linked),
                (true, Linked),
                (false, OtherCustodian),
                (false, Missing),
                (true, Missing)
            ]
        );
        assert_eq!(
            matrix.summary(),
            Summary {
                assignments: 5,
                active_assignments: 4,
                orphan_assignments: 4,
                orphan_links: 1,
                multi_case_locations: 2,
            }
        );
        assert_eq!(matrix.coverage().err(), Some(Error::UnresolvedReferences));
        assert_eq!(
            matrix.preview_case_release(TENANT, FIRST.case_id).err(),
            Some(Error::UnresolvedReferences)
        );
        Ok(())
    }

    #[test]
    fn a_single_stale_link_or_assignment_is_sufficient_to_block() -> Result<(), Error> {
        let stale = Assignment {
            custodian_id: BOB.custodian_id,
            ..PAST
        };
        for matrix in [
            Matrix::build(TENANT, &[ALICE], &[MAIL, SHARED], &[FIRST])?,
            Matrix::build(TENANT, &[ALICE, BOB], &[MAIL], &[FIRST, stale])?,
        ] {
            assert_eq!(
                matrix.preview_case_release(TENANT, FIRST.case_id).err(),
                Some(Error::UnresolvedReferences)
            );
        }
        Ok(())
    }

    #[test]
    fn all_sources_and_release_requests_must_match_the_verified_tenant() -> Result<(), Error> {
        let foreign = 11002;
        let custodian = Custodian {
            tenant_id: foreign,
            ..ALICE
        };
        let link = LocationLink {
            tenant_id: foreign,
            ..MAIL
        };
        let past = Assignment {
            tenant_id: foreign,
            ..PAST
        };
        for result in [
            Matrix::build(0, &[], &[], &[]),
            Matrix::build(TENANT, &[custodian], &[MAIL], &[FIRST]),
            Matrix::build(TENANT, &[ALICE], &[link], &[FIRST]),
            build(&[FIRST, past]),
        ] {
            assert_eq!(result.err(), Some(Error::TenantMismatch));
        }
        assert_eq!(
            build(&[FIRST])?
                .preview_case_release(foreign, FIRST.case_id)
                .err(),
            Some(Error::TenantMismatch)
        );
        Ok(())
    }

    #[test]
    fn nonpositive_ids_and_ambiguous_keys_fail_the_whole_snapshot() {
        for bad in [
            Assignment { case_id: 0, ..PAST },
            Assignment {
                hold_id: -1,
                ..PAST
            },
            Assignment {
                custodian_id: 0,
                ..PAST
            },
            Assignment {
                location_id: -1,
                ..PAST
            },
        ] {
            assert_eq!(build(&[FIRST, bad]).err(), Some(Error::InvalidId));
        }
        let bad = Custodian {
            custodian_id: 0,
            ..ALICE
        };
        let link = LocationLink {
            location_id: 0,
            ..MAIL
        };
        assert_eq!(
            Matrix::build(TENANT, &[bad], &[], &[]).err(),
            Some(Error::InvalidId)
        );
        assert_eq!(
            Matrix::build(TENANT, &[], &[link], &[]).err(),
            Some(Error::InvalidId)
        );
        assert_eq!(
            Matrix::build(TENANT, &[ALICE, ALICE], &[], &[]).err(),
            Some(Error::DuplicateCustodian)
        );
        assert_eq!(
            Matrix::build(TENANT, &[ALICE], &[MAIL, MAIL], &[]).err(),
            Some(Error::DuplicateLink)
        );
        for duplicate in [
            FIRST,
            Assignment {
                hold_id: FIRST.hold_id,
                ..PAST
            },
        ] {
            assert_eq!(build(&[FIRST, duplicate]).err(), Some(Error::DuplicateHold));
        }
    }

    #[test]
    fn row_limits_precede_filtering_and_deduplication() -> Result<(), Error> {
        let mut holds = (1..=MAX_ROWS)
            .map(|id| Assignment {
                hold_id: id as i64,
                ..FIRST
            })
            .collect::<Vec<_>>();
        let matrix = build(&holds)?;
        assert_eq!(matrix.rows().len(), MAX_ROWS);
        assert_eq!(matrix.summary().multi_case_locations, 0);
        assert_eq!(matrix.coverage()?.next().map(|c| c.active_cases), Some(1));
        holds.push(PAST);
        assert_eq!(build(&holds).err(), Some(Error::TooManyRows));
        assert_eq!(
            Matrix::build(TENANT, &vec![ALICE; MAX_ROWS + 1], &[], &[]).err(),
            Some(Error::TooManyRows)
        );
        assert_eq!(
            Matrix::build(TENANT, &[], &vec![MAIL; MAX_ROWS + 1], &[]).err(),
            Some(Error::TooManyRows)
        );
        Ok(())
    }

    #[test]
    fn order_is_stable_and_summary_contains_counts_only() -> Result<(), Error> {
        let matrix = build(&[SECOND, FIRST, PAST])?;
        let reordered = Matrix::build(
            TENANT,
            &[BOB, ALICE],
            &[SHARED, ARCHIVE, MAIL],
            &[PAST, SECOND, FIRST],
        )?;
        assert!(matrix.rows() == reordered.rows());
        assert_eq!(matrix.summary(), reordered.summary());
        assert_eq!(
            matrix.summary(),
            Summary {
                assignments: 3,
                active_assignments: 2,
                orphan_assignments: 0,
                orphan_links: 0,
                multi_case_locations: 1,
            }
        );
        let logged = format!("{:?}", matrix.summary());
        for id in [
            TENANT,
            FIRST.case_id,
            FIRST.custodian_id,
            FIRST.hold_id,
            FIRST.location_id,
        ] {
            assert!(!logged.contains(&id.to_string()));
        }
        Ok(())
    }
}
