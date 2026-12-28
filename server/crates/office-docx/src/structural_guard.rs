//! Stage B structural preflight for decoded DOCX snapshots (B03 #1069,
//! B05 #1070, B07 #1071 and B17 #1074).
//!
//! The host binds each complete inventory and its ancestry to an immutable
//! revision. Resolve styles, bookmarks and vertical continuations at decode
//! time. Keep IDs local to their snapshot. For XML-level checks see
//! [crate::table_nesting_guard] and [crate::footnote_integrity_guard].
//!
//! This guard does no I/O, merging or publication. The host must reauthorize
//! any subsequent operation, including [crate::branch_merge] and persistence.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;

pub use crate::footnote_integrity_guard::MAX_NOTE_REFERENCES;
pub use crate::table_nesting_guard::{MAX_COLUMNS, MAX_GRID_SLOTS, MAX_GRID_SPAN, MAX_ROWS};
pub use crate::toc::{MAX_ENTRIES, MAX_FIELDS, MAX_HEADINGS};

pub const MAX_HEADING_DEPTH: u8 = 9;

/// All components must be positive. Generation identifies the document
/// incarnation even when storage reuses the other identifiers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub space_id: i64,
    pub document_id: i64,
    pub generation: i64,
}

/// Live server authorization for the authenticated principal. For a merge
/// require permission to compare all three revisions in this scope, with
/// the two branch revisions in request order. `None` here means base only.
#[derive(Clone, Copy)]
pub struct Grant {
    pub scope: Scope,
    pub current_revision: i64,
    pub branch_revisions: Option<[i64; 2]>,
}

/// Stable positive heading target and resolved one-based outline level.
/// Levels may skip, as in [crate::toc_footnote_plan::build_outline].
#[derive(Clone, Copy)]
pub struct Heading {
    pub id: i64,
    pub depth: u8,
}

/// A logical cell, including its origin in both dimensions.
#[derive(Clone, Copy)]
pub struct Span {
    pub rows: usize,
    pub columns: usize,
}

/// Each row lists cell origins from left to right. Omit slots already
/// covered by a previous row. A fully continued row has no origins.
#[derive(Clone, Copy)]
pub struct Table<'a> {
    pub columns: usize,
    pub rows: &'a [&'a [Span]],
}

/// Supply every table (including nested tables), all heading targets, one
/// slice of resolved heading IDs per TOC, and ordinary footnotes only.
/// Separators and display markers are excluded. No partial inventories.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub scope: Scope,
    pub revision: i64,
    pub tables: &'a [Table<'a>],
    pub headings: &'a [Heading],
    pub toc_fields: &'a [&'a [i64]],
    pub footnote_ids: &'a [i32],
    pub footnote_refs: &'a [i32],
}

/// The host supplies the recorded fork point independently for each branch.
/// Revision IDs are opaque and need not increase in numeric order.
#[derive(Clone, Copy)]
pub struct Branch<'a> {
    pub base_revision: i64,
    pub snapshot: Snapshot<'a>,
}

macro_rules! redacted_debug {
    ($($name:ty),+) => {
        $(impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("[redacted]")
            }
        })+
    };
}

redacted_debug!(
    Scope,
    Grant,
    Heading,
    Span,
    Table<'_>,
    Snapshot<'_>,
    Branch<'_>
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    AccessDenied,
    InvalidRevision,
    StaleBase,
    RevisionCollision,
    Limit,
    InvalidTable,
    InvalidHeading,
    OrphanTocEntry,
    InvalidFootnote,
    OrphanFootnote,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DOCX structural check failed ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Check the current document alone or with exactly two review branches.
/// Obtain a fresh grant independently of the inputs on each call. Return
/// `None` for any missing grant, revocation, unknown state or lookup failure.
/// Access is rechecked before releasing success or a structural diagnostic.
pub fn validate(
    base: Snapshot<'_>,
    branches: Option<[Branch<'_>; 2]>,
    authorize: impl Fn() -> Option<Grant>,
) -> Result<(), Error> {
    let branches = branches.as_ref();
    let revisions = branches.map(|[left, right]| [left.snapshot.revision, right.snapshot.revision]);
    let check_access = || {
        let grant = authorize().ok_or(Error::AccessDenied)?;
        let scope = grant.scope;
        if scope.tenant_id <= 0
            || scope.owner_id <= 0
            || scope.space_id <= 0
            || scope.document_id <= 0
            || scope.generation <= 0
            || grant.current_revision <= 0
            || base.scope != scope
            || branches.is_some_and(|pair| pair.iter().any(|b| b.snapshot.scope != scope))
            || grant.branch_revisions != revisions
        {
            return Err(Error::AccessDenied);
        }
        if base.revision <= 0 {
            return Err(Error::InvalidRevision);
        }
        if grant.current_revision != base.revision {
            return Err(Error::StaleBase);
        }
        Ok(())
    };
    check_access()?;
    let result = check_snapshots(&base, branches);
    check_access()?;
    result
}

fn check_snapshots(base: &Snapshot<'_>, branches: Option<&[Branch<'_>; 2]>) -> Result<(), Error> {
    if let Some([left, right]) = branches {
        for branch in [left, right] {
            if branch.base_revision <= 0 || branch.snapshot.revision <= 0 {
                return Err(Error::InvalidRevision);
            }
            if branch.base_revision != base.revision {
                return Err(Error::StaleBase);
            }
            if branch.snapshot.revision == base.revision {
                return Err(Error::RevisionCollision);
            }
        }
        if left.snapshot.revision == right.snapshot.revision {
            return Err(Error::RevisionCollision);
        }
        left.snapshot.check()?;
        right.snapshot.check()?;
    }
    base.check()
}

impl Snapshot<'_> {
    fn check(&self) -> Result<(), Error> {
        if self.tables.len() > MAX_ROWS
            || self.headings.len() > MAX_HEADINGS
            || self.toc_fields.len() > MAX_FIELDS
            || self.footnote_ids.len() > MAX_NOTE_REFERENCES
            || self.footnote_refs.len() > MAX_NOTE_REFERENCES
        {
            return Err(Error::Limit);
        }

        let mut rows = MAX_ROWS;
        let mut slots = MAX_GRID_SLOTS;
        for table in self.tables {
            rows = rows.checked_sub(table.rows.len()).ok_or(Error::Limit)?;
            let size = table
                .rows
                .len()
                .checked_mul(table.columns)
                .ok_or(Error::Limit)?;
            slots = slots.checked_sub(size).ok_or(Error::Limit)?;
            table.check()?;
        }

        let mut targets = BTreeSet::new();
        for heading in self.headings {
            if heading.id <= 0
                || !(1..=MAX_HEADING_DEPTH).contains(&heading.depth)
                || !targets.insert(heading.id)
            {
                return Err(Error::InvalidHeading);
            }
        }
        let mut entries = MAX_ENTRIES;
        for &field in self.toc_fields {
            entries = entries.checked_sub(field.len()).ok_or(Error::Limit)?;
            if field.iter().any(|id| !targets.contains(id)) {
                return Err(Error::OrphanTocEntry);
            }
        }

        let mut notes = BTreeSet::new();
        for &id in self.footnote_ids {
            if id <= 0 || !notes.insert(id) {
                return Err(Error::InvalidFootnote);
            }
        }
        for id in self.footnote_refs {
            if *id <= 0 || !notes.remove(id) {
                return Err(Error::OrphanFootnote);
            }
        }
        if !notes.is_empty() {
            return Err(Error::OrphanFootnote);
        }
        Ok(())
    }
}

impl Table<'_> {
    fn check(&self) -> Result<(), Error> {
        if self.rows.is_empty() || !(1..=MAX_COLUMNS).contains(&self.columns) {
            return Err(Error::InvalidTable);
        }
        // Exclusive row end per column. Each occupied slot is charged once,
        // so work is bounded by the expanded grid even on very long merges.
        let mut until = [0; MAX_COLUMNS];
        for (index, &row) in self.rows.iter().enumerate() {
            if row.len() > self.columns {
                return Err(Error::InvalidTable);
            }
            let mut remaining = &mut until[..self.columns];
            for span in row {
                if span.rows == 0 || span.columns == 0 || span.columns > MAX_GRID_SPAN {
                    return Err(Error::InvalidTable);
                }
                let end = index
                    .checked_add(span.rows)
                    .filter(|&end| end <= self.rows.len())
                    .ok_or(Error::InvalidTable)?;
                let start = remaining
                    .iter()
                    .position(|&n| n <= index)
                    .ok_or(Error::InvalidTable)?;
                let (cell, rest) = remaining[start..]
                    .split_at_mut_checked(span.columns)
                    .ok_or(Error::InvalidTable)?;
                if cell.iter().any(|&n| n > index) {
                    return Err(Error::InvalidTable);
                }
                cell.fill(end);
                remaining = rest;
            }
            if remaining.iter().any(|&n| n <= index) {
                return Err(Error::InvalidTable);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const SCOPE: Scope = Scope {
        tenant_id: 101,
        owner_id: 102,
        space_id: 103,
        document_id: 104,
        generation: 105,
    };

    const READ: Grant = Grant {
        scope: SCOPE,
        current_revision: 106,
        branch_revisions: None,
    };
    const MERGE: Grant = Grant {
        branch_revisions: Some([107, 108]),
        ..READ
    };

    const UNIT: Span = span(1, 1);

    const fn span(rows: usize, columns: usize) -> Span {
        Span { rows, columns }
    }

    const BASE: Snapshot<'static> = Snapshot {
        scope: SCOPE,
        revision: 106,
        tables: &[Table {
            columns: 3,
            rows: &[&[UNIT, span(2, 2)], &[UNIT], &[span(1, 3)]],
        }],
        headings: &[Heading { id: 7, depth: 1 }, Heading { id: 8, depth: 9 }],
        toc_fields: &[&[7, 8], &[7]],
        footnote_ids: &[7, i32::MAX],
        footnote_refs: &[i32::MAX, 7],
    };

    const fn branch(revision: i64) -> Branch<'static> {
        Branch {
            base_revision: BASE.revision,
            snapshot: Snapshot { revision, ..BASE },
        }
    }

    const PAIR: [Branch<'static>; 2] = [branch(107), branch(108)];

    fn single(snapshot: Snapshot<'_>) -> Result<(), Error> {
        validate(snapshot, None, || Some(READ))
    }

    #[test]
    fn accepts_complete_snapshots_and_empty_documents() {
        assert_eq!(single(BASE), Ok(()));
        assert_eq!(validate(BASE, Some(PAIR), || Some(MERGE)), Ok(()));
        let empty = Snapshot {
            tables: &[],
            headings: &[],
            toc_fields: &[],
            footnote_ids: &[],
            footnote_refs: &[],
            ..BASE
        };
        assert_eq!(single(empty), Ok(()));
    }

    #[test]
    fn missing_partial_or_wrong_revision_grants_deny_before_inspection() {
        let broken = Snapshot {
            headings: &[],
            ..BASE
        };
        for grant in [
            None,
            Some(READ),
            Some(Grant {
                branch_revisions: Some([108, 107]),
                ..MERGE
            }),
            Some(Grant {
                branch_revisions: Some([107, 109]),
                ..MERGE
            }),
            Some(Grant {
                current_revision: 0,
                ..MERGE
            }),
        ] {
            assert_eq!(
                validate(broken, Some(PAIR), || grant),
                Err(Error::AccessDenied)
            );
        }
        assert_eq!(
            validate(BASE, None, || Some(MERGE)),
            Err(Error::AccessDenied)
        );
    }

    #[test]
    fn rechecks_authority_before_releasing_results_and_errors() {
        for headings in [BASE.headings, &[]] {
            let base = Snapshot { headings, ..BASE };
            let checked = Cell::new(false);
            let result = validate(base, Some(PAIR), || {
                (!checked.replace(true)).then_some(MERGE)
            });
            assert_eq!(result, Err(Error::AccessDenied));
        }
        let checked = Cell::new(false);
        let result = validate(BASE, None, || {
            Some(if checked.replace(true) {
                Grant {
                    current_revision: 109,
                    ..READ
                }
            } else {
                READ
            })
        });
        assert_eq!(result, Err(Error::StaleBase));
    }

    fn scopes(value: i64) -> [Scope; 5] {
        [
            Scope {
                tenant_id: value,
                ..SCOPE
            },
            Scope {
                owner_id: value,
                ..SCOPE
            },
            Scope {
                space_id: value,
                ..SCOPE
            },
            Scope {
                document_id: value,
                ..SCOPE
            },
            Scope {
                generation: value,
                ..SCOPE
            },
        ]
    }

    #[test]
    fn every_scope_component_must_be_positive_and_match_all_inputs() {
        for value in [0, -1] {
            for scope in scopes(value) {
                let base = Snapshot { scope, ..BASE };
                let grant = Grant { scope, ..READ };
                assert_eq!(
                    validate(base, None, || Some(grant)),
                    Err(Error::AccessDenied)
                );
            }
        }
        for scope in scopes(999) {
            assert_eq!(single(Snapshot { scope, ..BASE }), Err(Error::AccessDenied));
            for index in [0, 1] {
                let mut pair = PAIR;
                pair[index].snapshot.scope = scope;
                assert_eq!(
                    validate(BASE, Some(pair), || Some(MERGE)),
                    Err(Error::AccessDenied)
                );
            }
        }
    }

    #[test]
    fn rejects_stale_ancestry_even_when_both_branches_agree() {
        for revision in [105, 109] {
            for indices in [&[0usize][..], &[1], &[0, 1]] {
                let mut pair = PAIR;
                for &index in indices {
                    pair[index].base_revision = revision;
                }
                assert_eq!(
                    validate(BASE, Some(pair), || Some(MERGE)),
                    Err(Error::StaleBase)
                );
                let stale = Snapshot { revision, ..BASE };
                assert_eq!(
                    validate(stale, Some(pair), || Some(MERGE)),
                    Err(Error::StaleBase)
                );
            }
        }
    }

    #[test]
    fn all_revisions_are_positive_and_the_three_snapshots_are_distinct() {
        for revision in [0, -1] {
            assert_eq!(
                single(Snapshot { revision, ..BASE }),
                Err(Error::InvalidRevision)
            );
            for index in [0, 1] {
                let mut pair = PAIR;
                pair[index].base_revision = revision;
                assert_eq!(
                    validate(BASE, Some(pair), || Some(MERGE)),
                    Err(Error::InvalidRevision)
                );
            }
        }
        for (ids, error) in [
            ([0, 108], Error::InvalidRevision),
            ([107, -1], Error::InvalidRevision),
            ([106, 108], Error::RevisionCollision),
            ([107, 106], Error::RevisionCollision),
            ([107, 107], Error::RevisionCollision),
        ] {
            let grant = Grant {
                branch_revisions: Some(ids),
                ..MERGE
            };
            assert_eq!(
                validate(BASE, Some(ids.map(branch)), || Some(grant)),
                Err(error)
            );
        }
    }

    #[test]
    fn each_branch_resolves_its_own_references() {
        for index in [0, 1] {
            let mut pair = PAIR;
            pair[index].snapshot.headings = &[];
            assert_eq!(
                validate(BASE, Some(pair), || Some(MERGE)),
                Err(Error::OrphanTocEntry)
            );
            pair[index].snapshot = Snapshot {
                footnote_ids: &[],
                ..PAIR[index].snapshot
            };
            assert_eq!(
                validate(BASE, Some(pair), || Some(MERGE)),
                Err(Error::OrphanFootnote)
            );
        }
    }

    #[test]
    fn headings_need_unambiguous_positive_targets_and_word_depths() {
        for (id, depth) in [(0, 1), (-1, 2), (7, 0), (7, 10), (7, u8::MAX), (8, 1)] {
            assert_eq!(
                single(Snapshot {
                    headings: &[Heading { id, depth }, Heading { id: 8, depth: 2 }],
                    ..BASE
                }),
                Err(Error::InvalidHeading)
            );
        }
        for id in [-1, 0, 9] {
            assert_eq!(
                single(Snapshot {
                    toc_fields: &[&[7], &[8, id]],
                    ..BASE
                }),
                Err(Error::OrphanTocEntry)
            );
        }
    }

    #[test]
    fn heading_and_toc_limits_apply_across_fields() {
        let ids: Vec<_> = (1..=MAX_HEADINGS as i64).collect();
        let mut headings: Vec<_> = ids.iter().map(|&id| Heading { id, depth: 1 }).collect();
        let fields = [&ids[..], &ids[..]];
        assert_eq!(fields.iter().map(|f| f.len()).sum::<usize>(), MAX_ENTRIES);
        assert_eq!(
            single(Snapshot {
                headings: &headings,
                toc_fields: &fields,
                ..BASE
            }),
            Ok(())
        );
        assert_eq!(
            single(Snapshot {
                headings: &headings,
                toc_fields: &[&ids, &ids, &[1]],
                ..BASE
            }),
            Err(Error::Limit)
        );
        headings.push(Heading {
            id: i64::MAX,
            depth: 2,
        });
        assert_eq!(
            single(Snapshot {
                headings: &headings,
                ..BASE
            }),
            Err(Error::Limit)
        );
        let fields = [&[7][..]; MAX_FIELDS + 1];
        assert_eq!(
            single(Snapshot {
                toc_fields: &fields[..MAX_FIELDS],
                ..BASE
            }),
            Ok(())
        );
        assert_eq!(
            single(Snapshot {
                toc_fields: &fields,
                ..BASE
            }),
            Err(Error::Limit)
        );
    }

    #[test]
    fn footnotes_require_a_positive_bijection() {
        for id in [-1, 0, 7] {
            assert_eq!(
                single(Snapshot {
                    footnote_ids: &[7, id],
                    ..BASE
                }),
                Err(Error::InvalidFootnote)
            );
        }
        for refs in [
            &[7, 0][..],
            &[7, -1],
            &[7, 7],
            &[7, i32::MAX, 7],
            &[7, 8],
            &[7],
            &[],
        ] {
            assert_eq!(
                single(Snapshot {
                    footnote_refs: refs,
                    ..BASE
                }),
                Err(Error::OrphanFootnote)
            );
        }
    }

    #[test]
    fn note_budgets_cover_both_definitions_and_references() {
        let ids: Vec<_> = (1..=MAX_NOTE_REFERENCES as i32 + 1).collect();
        let full = &ids[..MAX_NOTE_REFERENCES];
        let snapshot = Snapshot {
            footnote_ids: full,
            footnote_refs: full,
            ..BASE
        };
        assert_eq!(single(snapshot), Ok(()));
        assert_eq!(
            single(Snapshot {
                footnote_ids: &ids,
                ..snapshot
            }),
            Err(Error::Limit)
        );
        assert_eq!(
            single(Snapshot {
                footnote_refs: &ids,
                ..snapshot
            }),
            Err(Error::Limit)
        );
    }

    fn table(columns: usize, rows: &[&[Span]]) -> Result<(), Error> {
        single(Snapshot {
            tables: &[Table { columns, rows }],
            ..BASE
        })
    }

    #[test]
    fn empty_ragged_overlapping_and_out_of_grid_cells_fail() {
        let cases: &[(usize, &[&[Span]])] = &[
            (0, &[&[]]),
            (1, &[]),
            (1, &[&[]]),
            (1, &[&[UNIT, UNIT]]),
            (2, &[&[UNIT]]),
            (2, &[&[span(1, 3)]]),
            (1, &[&[span(0, 1)]]),
            (1, &[&[span(1, 0)]]),
            (1, &[&[span(2, 1)]]),
            (1, &[&[UNIT], &[span(usize::MAX, 1)]]),
            (1, &[&[span(1, usize::MAX)]]),
            (1, &[&[span(2, 1)], &[UNIT]]),
            (3, &[&[UNIT, span(2, 1), UNIT], &[span(1, 2)]]),
            (MAX_COLUMNS + 1, &[&[span(1, MAX_COLUMNS), UNIT]]),
            (MAX_COLUMNS, &[&[span(1, MAX_GRID_SPAN + 1)]]),
        ];
        for &(columns, rows) in cases {
            assert_eq!(table(columns, rows), Err(Error::InvalidTable));
        }
        assert_eq!(table(usize::MAX, &[&[UNIT], &[UNIT]]), Err(Error::Limit));
        assert_eq!(
            table(3, &[&[UNIT, span(2, 1), UNIT], &[UNIT, UNIT], &[UNIT; 3]]),
            Ok(())
        );
    }

    #[test]
    fn long_merges_and_grid_budgets_include_continuations_and_other_tables() {
        let origin = [span(MAX_ROWS, 1)];
        let mut rows: Vec<&[Span]> = vec![&[]; MAX_ROWS];
        rows[0] = &origin;
        assert_eq!(table(1, &rows), Ok(()));
        let tall = Table {
            columns: 1,
            rows: &rows,
        };
        let extra = Table {
            columns: 1,
            rows: &[&[UNIT]],
        };
        assert_eq!(
            single(Snapshot {
                tables: &[tall, extra],
                ..BASE
            }),
            Err(Error::Limit)
        );

        let wide = [span(1, MAX_GRID_SPAN)];
        let rows = vec![&wide[..]; MAX_GRID_SLOTS / MAX_COLUMNS];
        let full = Table {
            columns: MAX_COLUMNS,
            rows: &rows,
        };
        assert_eq!(
            single(Snapshot {
                tables: &[full],
                ..BASE
            }),
            Ok(())
        );
        assert_eq!(
            single(Snapshot {
                tables: &[full, extra],
                ..BASE
            }),
            Err(Error::Limit)
        );

        let tables = vec![extra; MAX_ROWS + 1];
        assert_eq!(
            single(Snapshot {
                tables: &tables,
                ..BASE
            }),
            Err(Error::Limit)
        );
    }

    #[test]
    fn debug_and_errors_never_disclose_ids_or_structure() {
        let values: &[&dyn fmt::Debug] = &[
            &SCOPE,
            &MERGE,
            &PAIR[0],
            &BASE,
            &BASE.headings[0],
            &BASE.tables[0],
            &UNIT,
        ];
        for value in values {
            assert_eq!(format!("{value:#?}"), "[redacted]");
        }
        let error = single(Snapshot {
            footnote_ids: &[],
            ..BASE
        })
        .unwrap_err();
        assert_eq!(format!("{error:?}"), "OrphanFootnote");
        assert_eq!(
            error.to_string(),
            "DOCX structural check failed (OrphanFootnote)"
        );
    }
}
