//! RFC 5256 SORT over the complete set of hits from one authorized SEARCH.
//! The caller owns framing, charset decoding, grants and the read transaction.
//! Supply selection and row identities from that snapshot, never from command
//! arguments. Discard the plan on reselection or a snapshot change.
#![forbid(unsafe_code)]

use crate::search_ast_planner::{Candidate, Collation, NumberSpace, Selection, MAX_LITERAL_BYTES};
use crate::sort_thread::{base_subject, SortCriterion, SortKey};
use std::{cmp::Ordering, fmt};

/// One slot per standard key. Repetitions also consume slots.
pub const MAX_SORT_KEYS: usize = 7;
pub const MAX_ROWS: usize = 65_536;
/// Raw requested headers and generated comparison keys share this budget.
/// Each header, decoded value and key is also limited to MAX_LITERAL_BYTES.
pub const MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidSnapshot,
    EmptyCriteria,
    KeyLimit,
    UnsupportedCollation,
    UnavailableCollation,
    RowLimit,
    InvalidText,
    TextLimit,
    TotalByteLimit,
}

/// First addr-spec of each address field and unfolded subject, empty if
/// absent. Timestamps are UTC in the same units. Use None for a missing
/// or unusable sent date. Sequence numbers are original mailbox positions.
#[derive(Clone, Copy)]
pub struct SortRow<'a> {
    pub candidate: Candidate,
    pub arrival: i64,
    pub date: Option<i64>,
    pub size: u64,
    pub from: &'a str,
    pub to: &'a str,
    pub cc: &'a str,
    pub subject: &'a str,
}

pub struct SortPlan<'a> {
    selection: Selection,
    result_space: NumberSpace,
    collation: Collation,
    criteria: &'a [SortCriterion],
}

/// Expose the requested number space only after the entire sort succeeds.
pub struct SortResult(Vec<u32>);

impl SortResult {
    pub fn numbers(&self) -> &[u32] {
        &self.0
    }
}

impl fmt::Debug for SortRow<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SortRow([redacted])")
    }
}

impl fmt::Debug for SortPlan<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SortPlan([redacted])")
    }
}

impl fmt::Debug for SortResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SortResult([redacted])")
    }
}

/// Criteria are already decoded, most significant first. The session's
/// comparator name is independent of CHARSET. Never downgrade an unknown
/// comparator, even for an empty result or an all-numeric sort.
pub fn plan_sort<'a>(
    selection: Selection,
    result_space: NumberSpace,
    collation: &str,
    criteria: &'a [SortCriterion],
) -> Result<SortPlan<'a>, Error> {
    let scope = selection.scope;
    if scope.user_id <= 0 || scope.mailbox_id <= 0 || scope.folder_id <= 0 {
        return Err(Error::InvalidScope);
    }
    if selection.max_sequence == 0 && selection.max_uid != 0 {
        return Err(Error::InvalidSnapshot);
    }
    if criteria.is_empty() {
        return Err(Error::EmptyCriteria);
    }
    if criteria.len() > MAX_SORT_KEYS {
        return Err(Error::KeyLimit);
    }
    if collation.len() > "i;unicode-casemap".len() {
        return Err(Error::UnsupportedCollation);
    }
    let collation = collation.parse().map_err(|_| Error::UnsupportedCollation)?;
    Ok(SortPlan {
        selection,
        result_space,
        collation,
        criteria,
    })
}

struct Prepared<'a> {
    row: &'a SortRow<'a>,
    number: u32,
    from: Vec<u8>,
    to: Vec<u8>,
    cc: Vec<u8>,
    subject: Vec<u8>,
}

impl Prepared<'_> {
    fn compare(&self, other: &Self, criteria: &[SortCriterion]) -> Ordering {
        let (a, b) = (self.row, other.row);
        for criterion in criteria {
            let order = match criterion.key {
                SortKey::Arrival => a.arrival.cmp(&b.arrival),
                SortKey::Date => a
                    .date
                    .unwrap_or(a.arrival)
                    .cmp(&b.date.unwrap_or(b.arrival)),
                SortKey::Size => a.size.cmp(&b.size),
                SortKey::From => self.from.cmp(&other.from),
                SortKey::To => self.to.cmp(&other.to),
                SortKey::Cc => self.cc.cmp(&other.cc),
                SortKey::Subject => self.subject.cmp(&other.subject),
            };
            if !order.is_eq() {
                return if criterion.reverse {
                    order.reverse()
                } else {
                    order
                };
            }
        }
        // The implicit final sequence key is ascending even under UID SORT.
        a.candidate.sequence.cmp(&b.candidate.sequence)
    }
}

impl SortPlan<'_> {
    pub fn collation(&self) -> Collation {
        self.collation
    }

    /// Built-in RFC 4790 ASCII casemap, or RFC 5051 on ASCII values only.
    /// Unicode case folding alone cannot supply RFC 5051 decomposition.
    pub fn sort(&self, rows: &[SortRow<'_>]) -> Result<SortResult, Error> {
        self.sort_with_unicode_keys(rows, |text, out| {
            if !text.is_ascii() {
                return None;
            }
            let key = out.get_mut(..text.len())?;
            key.copy_from_slice(text.as_bytes());
            key.make_ascii_uppercase();
            Some(key.len())
        })
    }

    /// A trusted RFC 5051 provider must write a complete, lexicographically
    /// comparable key and return its length, or None on failure. Use the same
    /// provider for all nonempty Unicode values, including ASCII. Empty
    /// values sort first. ASCII casemap never invokes the provider.
    pub fn sort_with_unicode_keys(
        &self,
        rows: &[SortRow<'_>],
        mut unicode_key: impl FnMut(&str, &mut [u8]) -> Option<usize>,
    ) -> Result<SortResult, Error> {
        let mut prepared = self.checked_rows(rows)?;
        // Compute each requested text key once, outside the comparator.
        let mut remaining = MAX_TOTAL_BYTES;
        let mut key = |field, raw: &str| -> Result<Vec<u8>, Error> {
            if !self.criteria.iter().any(|c| c.key == field) {
                return Ok(Vec::new());
            }
            charge(&mut remaining, raw.len())?;
            if raw
                .chars()
                .any(|c| c.is_control() && !(field == SortKey::Subject && c == '\t'))
            {
                return Err(Error::InvalidText);
            }
            let subject;
            let value = if field == SortKey::Subject {
                subject = base_subject(raw);
                subject.as_str()
            } else {
                raw.rsplit_once('@').map_or(raw, |(local, _)| local)
            };
            if value.len() > MAX_LITERAL_BYTES {
                return Err(Error::TextLimit);
            }
            if value.chars().any(char::is_control) {
                return Err(Error::InvalidText);
            }
            if value.is_empty() {
                return Ok(Vec::new());
            }
            match self.collation {
                Collation::AsciiCasemap => {
                    charge(&mut remaining, value.len())?;
                    Ok(value.as_bytes().to_ascii_uppercase())
                }
                Collation::UnicodeCasemap => {
                    let mut out = [0; MAX_LITERAL_BYTES];
                    let len = unicode_key(value, &mut out).ok_or(Error::UnavailableCollation)?;
                    if len == 0 {
                        return Err(Error::UnavailableCollation);
                    }
                    charge(&mut remaining, len)?;
                    let bytes = out.get(..len).ok_or(Error::TextLimit)?;
                    Ok(bytes.to_vec())
                }
            }
        };
        for item in &mut prepared {
            item.from = key(SortKey::From, item.row.from)?;
            item.to = key(SortKey::To, item.row.to)?;
            item.cc = key(SortKey::Cc, item.row.cc)?;
            item.subject = key(SortKey::Subject, item.row.subject)?;
        }
        prepared.sort_unstable_by(|a, b| a.compare(b, self.criteria));
        Ok(SortResult(prepared.into_iter().map(|r| r.number).collect()))
    }

    fn checked_rows<'a>(&self, rows: &'a [SortRow<'a>]) -> Result<Vec<Prepared<'a>>, Error> {
        if rows.len() > MAX_ROWS {
            return Err(Error::RowLimit);
        }
        if rows
            .iter()
            .any(|r| r.candidate.scope != self.selection.scope)
        {
            return Err(Error::InvalidScope);
        }

        // Check every identity before reading any header. Matches may arrive
        // out of order and have gaps. Membership UIDs increase in sequence
        // order, with missing UIDs last as in the mailbox projection.
        let mut ordered: Vec<_> = rows.iter().collect();
        ordered.sort_unstable_by_key(|r| r.candidate.sequence);
        let mut previous_sequence = 0;
        let mut previous_uid = Some(0);
        let mut prepared = Vec::with_capacity(rows.len());
        for row in ordered {
            let Candidate { sequence, uid, .. } = row.candidate;
            if sequence <= previous_sequence || sequence > self.selection.max_sequence {
                return Err(Error::InvalidSnapshot);
            }
            if let Some(value) = uid {
                if value > self.selection.max_uid || previous_uid.is_none_or(|last| value <= last) {
                    return Err(Error::InvalidSnapshot);
                }
            }
            previous_sequence = sequence;
            previous_uid = uid;
            let number = match self.result_space {
                NumberSpace::Sequence => sequence,
                NumberSpace::Uid => uid.ok_or(Error::InvalidSnapshot)?,
            };
            prepared.push(Prepared {
                row,
                number,
                from: Vec::new(),
                to: Vec::new(),
                cc: Vec::new(),
                subject: Vec::new(),
            });
        }
        Ok(prepared)
    }
}

fn charge(remaining: &mut usize, bytes: usize) -> Result<(), Error> {
    if bytes > MAX_LITERAL_BYTES {
        return Err(Error::TextLimit);
    }
    *remaining = remaining.checked_sub(bytes).ok_or(Error::TotalByteLimit)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search_ast_planner::{NumberSpace::*, Scope};
    use SortKey::*;

    const ASCII: &str = "i;ascii-casemap";
    const UNICODE: &str = "i;unicode-casemap";
    const SCOPE: Scope = Scope {
        user_id: 101,
        mailbox_id: 202,
        folder_id: 303,
    };
    const SELECTED: Selection = Selection {
        scope: SCOPE,
        max_sequence: 10,
        max_uid: 100,
    };

    fn row(sequence: u32, uid: u32) -> SortRow<'static> {
        SortRow {
            candidate: Candidate {
                scope: SCOPE,
                sequence,
                uid: Some(uid),
            },
            arrival: 0,
            date: None,
            size: 0,
            from: "",
            to: "",
            cc: "",
            subject: "",
        }
    }

    const fn asc(key: SortKey) -> SortCriterion {
        SortCriterion {
            key,
            reverse: false,
        }
    }

    #[test]
    fn raw_criteria_and_comparator_names_are_checked_at_planning_time() {
        let keys = [asc(Size); MAX_SORT_KEYS];
        assert_eq!(
            plan_sort(SELECTED, Uid, ASCII, &[]).unwrap_err(),
            Error::EmptyCriteria
        );
        assert_eq!(
            plan_sort(SELECTED, Uid, ASCII, &[asc(Size); MAX_SORT_KEYS + 1]).unwrap_err(),
            Error::KeyLimit
        );
        for (name, expected) in [
            ("I;Ascii-CASEMAP", Collation::AsciiCasemap),
            ("I;UNICODE-CASEMAP", Collation::UnicodeCasemap),
        ] {
            let plan = plan_sort(SELECTED, Uid, name, &keys).unwrap();
            assert_eq!(plan.collation(), expected);
            assert!(plan.sort(&[]).unwrap().numbers().is_empty());
        }
        for name in [
            "",
            "UTF-8",
            "i;octet",
            "i;ascii-casemap ",
            "i;ascii-casemap\0",
            "i;unicode-casemap-x",
        ] {
            assert_eq!(
                plan_sort(SELECTED, Uid, name, &keys).unwrap_err(),
                Error::UnsupportedCollation
            );
        }
    }

    #[test]
    fn all_seven_keys_use_mailbox_projections_and_original_numbers() {
        let rows = [
            SortRow {
                arrival: i64::MIN,
                date: Some(i64::MAX),
                size: 30,
                from: "Ada@a",
                to: "b@z",
                cc: "A@x",
                subject: "Re: [list] =?UTF-8?Q?Apple?=",
                ..row(8, 80)
            },
            SortRow {
                arrival: 3,
                date: Some(-1),
                size: 10,
                from: "ada@z",
                to: "c@a",
                subject: "Zoo",
                ..row(5, 50)
            },
            SortRow {
                arrival: 1,
                size: u64::MAX,
                from: "bob@a",
                to: "a@x",
                cc: "a@z",
                subject: "apple (fwd)",
                ..row(2, 20)
            },
        ];
        for (key, expected) in [
            (Arrival, [8, 2, 5]),
            (Date, [5, 2, 8]),
            (Size, [5, 8, 2]),
            (From, [5, 8, 2]),
            (To, [2, 8, 5]),
            (Cc, [5, 2, 8]),
            (Subject, [2, 8, 5]),
        ] {
            let criteria = [asc(key)];
            for name in [ASCII, UNICODE] {
                let plan = plan_sort(SELECTED, Sequence, name, &criteria).unwrap();
                assert_eq!(plan.sort(&rows).unwrap().numbers(), expected, "{key:?}");
            }
        }
    }

    #[test]
    fn reverse_is_local_and_complete_ties_always_use_ascending_sequence() {
        let mut rows = [
            SortRow {
                size: 4,
                arrival: 2,
                ..row(3, 30)
            },
            SortRow {
                size: 4,
                arrival: 1,
                ..row(9, 90)
            },
            SortRow {
                size: 4,
                arrival: 1,
                ..row(5, 50)
            },
            row(1, 10),
        ];
        let criteria = [
            SortCriterion {
                key: Size,
                reverse: true,
            },
            asc(Arrival),
        ];
        let plan = plan_sort(SELECTED, Uid, ASCII, &criteria).unwrap();
        for _ in 0..rows.len() {
            assert_eq!(plan.sort(&rows).unwrap().numbers(), [50, 90, 30, 10]);
            rows.rotate_left(1);
        }
    }

    #[test]
    fn reversed_last_key_does_not_reverse_the_implicit_tie_break() {
        let keys = [
            asc(From),
            asc(To),
            asc(Cc),
            asc(Arrival),
            asc(Date),
            asc(Size),
            SortCriterion {
                key: Subject,
                reverse: true,
            },
        ];
        let plan = plan_sort(SELECTED, Sequence, ASCII, &keys).unwrap();
        let rows = [
            SortRow {
                subject: "Re: Z",
                ..row(9, 90)
            },
            SortRow {
                subject: "a",
                ..row(1, 10)
            },
            SortRow {
                subject: "z",
                ..row(5, 50)
            },
            SortRow {
                from: "b@x",
                subject: "zz",
                ..row(2, 20)
            },
        ];
        assert_eq!(plan.sort(&rows).unwrap().numbers(), [5, 9, 1, 2]);
    }

    #[test]
    fn scope_and_snapshot_are_checked_before_collation() {
        let keys = [asc(Subject)];
        for scope in [
            Scope {
                user_id: 0,
                ..SCOPE
            },
            Scope {
                mailbox_id: -1,
                ..SCOPE
            },
            Scope {
                folder_id: 0,
                ..SCOPE
            },
        ] {
            let selection = Selection { scope, ..SELECTED };
            assert_eq!(
                plan_sort(selection, Uid, ASCII, &keys).unwrap_err(),
                Error::InvalidScope
            );
        }
        let invalid = Selection {
            max_sequence: 0,
            ..SELECTED
        };
        assert_eq!(
            plan_sort(invalid, Sequence, ASCII, &keys).unwrap_err(),
            Error::InvalidSnapshot
        );
        let plan = plan_sort(SELECTED, Uid, UNICODE, &keys).unwrap();
        let first = SortRow {
            subject: "private",
            ..row(2, 20)
        };
        let mut calls = 0;
        let mut check = |other| {
            plan.sort_with_unicode_keys(&[first, other], |_, _| {
                calls += 1;
                None
            })
            .unwrap_err()
        };
        for scope in [
            Scope {
                user_id: 102,
                ..SCOPE
            },
            Scope {
                mailbox_id: 203,
                ..SCOPE
            },
            Scope {
                folder_id: 304,
                ..SCOPE
            },
        ] {
            let mut foreign = row(3, 30);
            foreign.candidate.scope = scope;
            assert_eq!(check(foreign), Error::InvalidScope);
        }
        let mut missing = row(3, 30);
        missing.candidate.uid = None;
        for bad in [
            row(0, 1),
            row(11, 90),
            row(3, 0),
            row(3, 101),
            row(2, 30),
            row(3, 20),
            row(3, 19),
            missing,
        ] {
            assert_eq!(check(bad), Error::InvalidSnapshot);
        }
        assert_eq!(calls, 0);
        let seq = plan_sort(SELECTED, Sequence, ASCII, &keys).unwrap();
        assert_eq!(seq.sort(&[missing, first]).unwrap().numbers(), [3, 2]);
    }

    #[test]
    fn unicode_needs_complete_keys_and_never_falls_back() {
        let keys = [asc(Subject), asc(Subject)];
        let rows = [
            SortRow {
                subject: "Re: É",
                ..row(1, 10)
            },
            SortRow {
                subject: "z",
                ..row(2, 20)
            },
            SortRow {
                subject: "e\u{301}",
                ..row(3, 30)
            },
        ];
        let ascii = plan_sort(SELECTED, Uid, ASCII, &keys).unwrap();
        let result = ascii.sort_with_unicode_keys(&rows, |_, _| None).unwrap();
        assert_eq!(result.numbers(), [30, 20, 10]);
        let plan = plan_sort(SELECTED, Uid, UNICODE, &keys).unwrap();
        assert_eq!(plan.sort(&rows).unwrap_err(), Error::UnavailableCollation);
        let mut calls = 0;
        let result = plan
            .sort_with_unicode_keys(&rows, |value, out| {
                calls += 1;
                let key = match value {
                    "É" | "e\u{301}" => "E\u{301}",
                    "z" => "Z",
                    _ => return None,
                };
                out.get_mut(..key.len())?.copy_from_slice(key.as_bytes());
                Some(key.len())
            })
            .unwrap();
        assert_eq!(calls, rows.len());
        assert_eq!(result.numbers(), [10, 30, 20]);
        assert_eq!(
            plan.sort_with_unicode_keys(&rows, |_, _| Some(usize::MAX))
                .unwrap_err(),
            Error::TextLimit
        );
        assert_eq!(
            plan.sort_with_unicode_keys(&rows, |_, _| Some(0))
                .unwrap_err(),
            Error::UnavailableCollation
        );
    }

    #[test]
    fn limits_apply_before_decoding_and_across_all_rows() {
        let keys = [asc(From)];
        let selection = Selection {
            max_sequence: u32::MAX,
            max_uid: u32::MAX,
            ..SELECTED
        };
        let plan = plan_sort(selection, Uid, ASCII, &keys).unwrap();
        let long = "x".repeat(MAX_LITERAL_BYTES + 1);
        let bad = SortRow {
            from: &long,
            ..row(1, 10)
        };
        assert_eq!(plan.sort(&[bad]).unwrap_err(), Error::TextLimit);
        let numeric = [asc(Size)];
        let unused = plan_sort(selection, Uid, ASCII, &numeric).unwrap();
        assert_eq!(unused.sort(&[bad]).unwrap().numbers(), [10]);
        assert_eq!(
            plan.sort(&vec![bad; MAX_ROWS + 1]).unwrap_err(),
            Error::RowLimit
        );
        let full = "x".repeat(MAX_LITERAL_BYTES);
        let mut rows: Vec<_> = (1u32..)
            .take(MAX_TOTAL_BYTES / (2 * MAX_LITERAL_BYTES))
            .map(|i| SortRow {
                from: &full,
                ..row(i, i)
            })
            .collect();
        assert_eq!(plan.sort(&rows).unwrap().numbers().len(), rows.len());
        rows.push(SortRow {
            from: "x",
            ..row(u32::MAX, u32::MAX)
        });
        assert_eq!(plan.sort(&rows).unwrap_err(), Error::TotalByteLimit);
    }

    #[test]
    fn debug_never_discloses_scope_headers_or_result_numbers() {
        let keys = [asc(Subject)];
        let plan = plan_sort(SELECTED, Uid, ASCII, &keys).unwrap();
        let item = SortRow {
            subject: "private",
            from: "secret@example.invalid",
            ..row(9, 99)
        };
        let result = plan.sort(&[item]).unwrap();
        assert_eq!(format!("{item:#?}"), "SortRow([redacted])");
        assert_eq!(format!("{plan:?}"), "SortPlan([redacted])");
        assert_eq!(format!("{result:#?}"), "SortResult([redacted])");
        for subject in ["bad\r\nvalue", "=?utf-8?Q?bad=00value?="] {
            let err = plan.sort(&[SortRow { subject, ..item }]).unwrap_err();
            assert_eq!(format!("{err:?}"), "InvalidText");
        }
    }
}
