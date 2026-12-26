//! Plan decoded RFC 3501 SEARCH keys for one authorized selection. The caller
//! owns framing, charset negotiation and the read transaction. Supply the
//! selection and candidate identities from that same snapshot. Never derive
//! them from search keys. No SQL, capability advertisement or session changes.
#![forbid(unsafe_code)]

use std::fmt;

pub const MAX_DEPTH: usize = 64;
pub const MAX_TERMS: usize = 256;
pub const MAX_SET_BYTES: usize = 8192;
/// Counts input members across all sets, before merging duplicates.
pub const MAX_RANGES: usize = 1024;
/// Applies separately to the original and folded UTF-8.
pub const MAX_LITERAL_BYTES: usize = 4096;
/// Aggregate variable data, including names, raw sets and folded keys.
pub const MAX_TOTAL_BYTES: usize = 65_536;
pub const MAX_COST: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidSnapshot,
    EmptyGroup,
    DepthLimit,
    TermLimit,
    CostLimit,
    SetLimit,
    InvalidSet,
    LiteralLimit,
    TotalByteLimit,
    InvalidUtf8,
    InvalidLiteral,
    InvalidHeader,
    InvalidKeyword,
    InvalidDate,
    UnsupportedCollation,
    UnavailablePredicate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub user_id: i64,
    pub mailbox_id: i64,
    /// Selected folder tag, including for secondary mailboxes.
    pub folder_id: i64,
}

#[derive(Clone, Copy, Debug)]
pub struct Selection {
    pub scope: Scope,
    /// All unexpunged rows before applying any criteria.
    pub max_sequence: u32,
    /// Highest effective membership UID, or zero if none are available.
    pub max_uid: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Candidate {
    pub scope: Scope,
    pub sequence: u32,
    pub uid: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NumberSpace {
    Sequence,
    Uid,
}

/// RFC 5255 comparator selected by the session, independently of CHARSET.
/// Unknown names fail without falling back to a different comparator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Collation {
    AsciiCasemap,
    UnicodeCasemap,
}

impl std::str::FromStr for Collation {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self, Error> {
        if name.eq_ignore_ascii_case("i;unicode-casemap") {
            Ok(Self::UnicodeCasemap)
        } else if name.eq_ignore_ascii_case("i;ascii-casemap") {
            Ok(Self::AsciiCasemap)
        } else {
            Err(Error::UnsupportedCollation)
        }
    }
}

fn literal(bytes: &[u8]) -> Result<&str, Error> {
    if bytes.len() > MAX_LITERAL_BYTES {
        return Err(Error::LiteralLimit);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidUtf8)?;
    if text.chars().any(char::is_control) {
        return Err(Error::InvalidLiteral);
    }
    Ok(text)
}

impl Collation {
    /// Locale-independent case key for a decoded literal. This is only the
    /// case step. Rust std lacks the decomposition tables for RFC 5051.
    /// A full comparator must use the original text and the negotiated
    /// collation, or return UnavailablePredicate if it cannot do so.
    pub fn fold(self, bytes: &[u8]) -> Result<String, Error> {
        self.fold_validated(literal(bytes)?)
    }

    fn fold_validated(self, text: &str) -> Result<String, Error> {
        if self == Self::AsciiCasemap || text.is_ascii() {
            return Ok(text.to_ascii_lowercase());
        }
        let mut key = String::with_capacity(text.len());
        let mut append = |ch: char| -> Result<(), Error> {
            charge_len(
                key.len(),
                ch.len_utf8(),
                MAX_LITERAL_BYTES,
                Error::LiteralLimit,
            )?;
            key.push(ch);
            Ok(())
        };
        // Fold one scalar at a time to avoid contextual final sigma. Lower
        // first for capital sharp S, then expand e.g. ß and ligatures. Keep
        // dotless i distinct under locale-independent case folding.
        for lower in text.chars().flat_map(char::to_lowercase) {
            if lower == 'ı' {
                append(lower)?;
            } else {
                for ch in lower.to_uppercase().flat_map(char::to_lowercase) {
                    append(ch)?;
                }
            }
        }
        Ok(key)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Flag {
    Answered,
    Deleted,
    Draft,
    Flagged,
    Recent,
    Seen,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TextField<'a> {
    From,
    To,
    Cc,
    Bcc,
    Subject,
    Header(&'a str),
    Body,
    Text,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DateKey {
    Before,
    On,
    Since,
    SentBefore,
    SentOn,
    SentSince,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl Date {
    fn validate(self) -> Result<(), Error> {
        let leap = self.year.is_multiple_of(4)
            && (!self.year.is_multiple_of(100) || self.year.is_multiple_of(400));
        let last = match self.month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            _ => return Err(Error::InvalidDate),
        };
        if !(1900..=9999).contains(&self.year) || !(1..=last).contains(&self.day) {
            return Err(Error::InvalidDate);
        }
        Ok(())
    }
}

/// Borrowed so rejecting a deeply nested key also has bounded drop cost.
/// Adjacent keys form And. Lower UN* and OLD to Not, NEW to RECENT AND
/// UNSEEN. OR is binary. A bare set always uses Sequence, even in UID SEARCH.
#[derive(Clone, Copy)]
pub enum SearchKey<'a> {
    And(&'a [Self]),
    Or(&'a Self, &'a Self),
    Not(&'a Self),
    All,
    Set(NumberSpace, &'a str),
    Flag(Flag),
    Keyword(&'a str),
    Larger(u32),
    Smaller(u32),
    Date(DateKey, Date),
    Text(TextField<'a>, &'a [u8]),
}

/// Only these tests need message data from the caller. Names and text are
/// literal values. HEADER with an empty string tests field presence. Treat
/// %, _ and backslash literally and check keywords in the selected mailbox.
#[derive(Eq, PartialEq)]
pub enum Predicate<'a> {
    Flag(Flag),
    Keyword(&'a str),
    Larger(u32),
    Smaller(u32),
    Date(DateKey, Date),
    Text {
        field: TextField<'a>,
        collation: Collation,
        original: &'a str,
        folded: String,
    },
}

impl fmt::Debug for Predicate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Flag(_) => "Flag(..)",
            Self::Keyword(_) => "Keyword(..)",
            Self::Larger(_) => "Larger(..)",
            Self::Smaller(_) => "Smaller(..)",
            Self::Date(..) => "Date(..)",
            Self::Text { .. } => "Text { .. }",
        })
    }
}

enum Expr<'a> {
    And(Vec<Self>),
    Or(Box<Self>, Box<Self>),
    Not(Box<Self>),
    All,
    Set(NumberSpace, Vec<(u32, u32)>),
    Test(Predicate<'a>),
}

#[derive(Debug, Default, Clone, Copy, Eq, PartialEq)]
pub struct Stats {
    pub terms: usize,
    pub depth: usize,
    pub ranges: usize,
    pub bytes: usize,
    pub cost: usize,
}

fn charge_len(current: usize, add: usize, cap: usize, error: Error) -> Result<usize, Error> {
    current.checked_add(add).filter(|&n| n <= cap).ok_or(error)
}

impl Stats {
    fn charge(&mut self, units: usize) -> Result<(), Error> {
        self.cost = charge_len(self.cost, units, MAX_COST, Error::CostLimit)?;
        Ok(())
    }

    fn record_bytes(&mut self, len: usize) -> Result<(), Error> {
        self.bytes = charge_len(self.bytes, len, MAX_TOTAL_BYTES, Error::TotalByteLimit)?;
        self.charge(len.div_ceil(64))
    }
}

fn endpoint(token: &str, space: NumberSpace, last: u32) -> Result<u32, Error> {
    let n = if token == "*" {
        last
    } else {
        if token.is_empty() || token.starts_with('0') || !token.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Error::InvalidSet);
        }
        token.parse::<u32>().map_err(|_| Error::InvalidSet)?
    };
    if space == NumberSpace::Sequence && (n == 0 || n > last) {
        return Err(Error::InvalidSet);
    }
    Ok(n)
}

fn normalize_set(
    raw: &str,
    space: NumberSpace,
    last: u32,
    stats: &mut Stats,
) -> Result<Vec<(u32, u32)>, Error> {
    if raw.len() > MAX_SET_BYTES {
        return Err(Error::SetLimit);
    }
    stats.record_bytes(raw.len())?;
    let mut ranges = Vec::new();
    for item in raw.split(',') {
        stats.ranges = charge_len(stats.ranges, 1, MAX_RANGES, Error::SetLimit)?;
        stats.charge(2)?;
        let (a, b) = item.split_once(':').unwrap_or((item, item));
        let a = endpoint(a, space, last)?;
        let b = endpoint(b, space, last)?;
        // Resolve * before clipping. UID 999:* still includes the last UID
        // when the last UID is less than 999. Never enumerate a span.
        let lo = a.min(b);
        if last != 0 && lo <= last {
            ranges.push((lo, a.max(b).min(last)));
        }
    }
    ranges.sort_unstable();
    ranges.dedup_by(|next, prev| {
        if next.0 <= prev.1 || prev.1.checked_add(1) == Some(next.0) {
            prev.1 = prev.1.max(next.1);
            true
        } else {
            false
        }
    });
    Ok(ranges)
}

struct Planner {
    selection: Selection,
    collation: Collation,
    stats: Stats,
}

impl Planner {
    fn compile<'a>(&mut self, key: &SearchKey<'a>, parent_depth: usize) -> Result<Expr<'a>, Error> {
        let depth = charge_len(parent_depth, 1, MAX_DEPTH, Error::DepthLimit)?;
        self.stats.depth = self.stats.depth.max(depth);
        self.stats.terms = charge_len(self.stats.terms, 1, MAX_TERMS, Error::TermLimit)?;
        self.stats.charge(1)?;
        let test = match *key {
            SearchKey::And(keys) => {
                if keys.is_empty() {
                    return Err(Error::EmptyGroup);
                }
                // Never reserve from an unchecked slice length.
                charge_len(self.stats.terms, keys.len(), MAX_TERMS, Error::TermLimit)?;
                let mut children = Vec::new();
                for child in keys {
                    children.push(self.compile(child, depth)?);
                }
                return Ok(Expr::And(children));
            }
            SearchKey::Or(left, right) => {
                self.stats.charge(4)?;
                return Ok(Expr::Or(
                    Box::new(self.compile(left, depth)?),
                    Box::new(self.compile(right, depth)?),
                ));
            }
            SearchKey::Not(inner) => return Ok(Expr::Not(Box::new(self.compile(inner, depth)?))),
            SearchKey::All => return Ok(Expr::All),
            SearchKey::Set(space, raw) => {
                let last = match space {
                    NumberSpace::Sequence => self.selection.max_sequence,
                    NumberSpace::Uid => self.selection.max_uid,
                };
                return Ok(Expr::Set(
                    space,
                    normalize_set(raw, space, last, &mut self.stats)?,
                ));
            }
            SearchKey::Flag(flag) => Predicate::Flag(flag),
            SearchKey::Larger(size) => Predicate::Larger(size),
            SearchKey::Smaller(size) => Predicate::Smaller(size),
            SearchKey::Date(kind, date) => {
                date.validate()?;
                Predicate::Date(kind, date)
            }
            SearchKey::Keyword(name) => {
                if name.is_empty()
                    || name.len() > 255
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_graphic() && !b"(){%*\"\\]".contains(&b))
                {
                    return Err(Error::InvalidKeyword);
                }
                self.stats.record_bytes(name.len())?;
                self.stats.charge(8)?;
                Predicate::Keyword(name)
            }
            SearchKey::Text(field, bytes) => {
                if let TextField::Header(name) = field {
                    if name.is_empty()
                        || name.len() > 255
                        || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
                    {
                        return Err(Error::InvalidHeader);
                    }
                    self.stats.record_bytes(name.len())?;
                }
                self.stats.charge(match field {
                    TextField::Text => 256,
                    TextField::Body => 128,
                    _ => 16,
                })?;
                let original = literal(bytes)?;
                self.stats.record_bytes(original.len())?;
                let folded = self.collation.fold_validated(original)?;
                self.stats.record_bytes(folded.len())?;
                Predicate::Text {
                    field,
                    collation: self.collation,
                    original,
                    folded,
                }
            }
        };
        Ok(Expr::Test(test))
    }
}

/// The mandatory selection is outside the entire boolean expression. Only
/// matching_number can evaluate it. Discard the plan on a snapshot change.
pub struct SearchPlan<'a> {
    selection: Selection,
    result_space: NumberSpace,
    root: Expr<'a>,
    stats: Stats,
}

impl fmt::Debug for SearchPlan<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SearchPlan")
            .field("scope", &self.scope())
            .field("result_space", &self.result_space)
            .field("stats", &self.stats)
            .finish()
    }
}

/// Charge every node (including the root), both OR branches and all ranges
/// even when execution could short circuit. Extra units approximate relative
/// work per row for branching, keyword lookups, header and full-text scans.
pub fn plan_search<'a>(
    selection: Selection,
    result_space: NumberSpace,
    collation: Collation,
    key: &SearchKey<'a>,
) -> Result<SearchPlan<'a>, Error> {
    let scope = selection.scope;
    if scope.user_id <= 0 || scope.mailbox_id <= 0 || scope.folder_id <= 0 {
        return Err(Error::InvalidScope);
    }
    if selection.max_sequence == 0 && selection.max_uid != 0 {
        return Err(Error::InvalidSnapshot);
    }
    let mut planner = Planner {
        selection,
        collation,
        stats: Stats::default(),
    };
    let root = planner.compile(key, 0)?;
    Ok(SearchPlan {
        selection,
        result_space,
        root,
        stats: planner.stats,
    })
}

impl Candidate {
    fn number(self, space: NumberSpace) -> Option<u32> {
        match space {
            NumberSpace::Sequence => Some(self.sequence),
            NumberSpace::Uid => self.uid,
        }
    }
}

impl Expr<'_> {
    fn matches(
        &self,
        row: Candidate,
        test: &mut impl FnMut(&Predicate<'_>) -> Result<bool, Error>,
    ) -> Result<bool, Error> {
        Ok(match self {
            Self::All => true,
            Self::Test(predicate) => test(predicate)?,
            Self::Not(inner) => !inner.matches(row, test)?,
            Self::Or(left, right) => left.matches(row, test)? || right.matches(row, test)?,
            Self::And(children) => {
                for child in children {
                    if !child.matches(row, test)? {
                        return Ok(false);
                    }
                }
                true
            }
            Self::Set(space, ranges) => row.number(*space).is_some_and(|number| {
                let index = ranges.partition_point(|&(_, hi)| hi < number);
                ranges.get(index).is_some_and(|&(lo, _)| lo <= number)
            }),
        })
    }
}

impl SearchPlan<'_> {
    pub fn scope(&self) -> Scope {
        self.selection.scope
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Evaluate only within the authorized selection. Use an error for an
    /// unavailable field or comparator so NOT cannot turn failure into a hit.
    /// Withhold all results if any evaluation fails.
    pub fn matching_number(
        &self,
        row: Candidate,
        mut test: impl FnMut(&Predicate<'_>) -> Result<bool, Error>,
    ) -> Result<Option<u32>, Error> {
        if row.scope != self.scope() {
            return Ok(None);
        }
        if row.sequence == 0
            || row.sequence > self.selection.max_sequence
            || row
                .uid
                .is_some_and(|uid| uid == 0 || uid > self.selection.max_uid)
        {
            return Err(Error::InvalidSnapshot);
        }
        let Some(number) = row.number(self.result_space) else {
            return Ok(None);
        };
        Ok(self.root.matches(row, &mut test)?.then_some(number))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Collation::{AsciiCasemap, UnicodeCasemap};
    use NumberSpace::{Sequence, Uid};
    use SearchKey::{All, And, Not, Or, Set, Text};

    const SCOPE: Scope = Scope {
        user_id: 7,
        mailbox_id: 19,
        folder_id: 41,
    };
    const SELECTED: Selection = Selection {
        scope: SCOPE,
        max_sequence: 5,
        max_uid: 80,
    };
    const ROW: Candidate = Candidate {
        scope: SCOPE,
        sequence: 2,
        uid: Some(40),
    };

    fn plan<'a>(key: &SearchKey<'a>) -> Result<SearchPlan<'a>, Error> {
        plan_search(SELECTED, Sequence, UnicodeCasemap, key)
    }

    fn unavailable(_: &Predicate<'_>) -> Result<bool, Error> {
        Err(Error::UnavailablePredicate)
    }

    #[test]
    fn debug_omits_search_literals_from_plans_and_predicates() {
        let keys = [
            Text(TextField::Header("X-Private"), b"PrivateText"),
            SearchKey::Keyword("PrivateKeyword"),
        ];
        let search = plan(&And(&keys)).unwrap();
        assert_eq!(
            format!("{search:?}"),
            format!(
                "SearchPlan {{ scope: {SCOPE:?}, result_space: Sequence, stats: {:?} }}",
                search.stats()
            )
        );
        let mut seen = 0;
        let hit = search.matching_number(ROW, |predicate| {
            for output in [format!("{predicate:?}"), format!("{predicate:#?}")] {
                assert!(!output.to_ascii_lowercase().contains("private"));
            }
            seen += 1;
            Ok(true)
        });
        assert_eq!(hit, Ok(Some(ROW.sequence)));
        assert_eq!(seen, 2);
    }

    #[test]
    fn scope_is_mandatory_and_cannot_be_negated_or_bypassed() {
        let key = Or(&Not(&SearchKey::Flag(Flag::Deleted)), &All);
        let search = plan(&key).unwrap();
        assert_eq!(search.scope(), SCOPE);
        assert_eq!(search.matching_number(ROW, |_| Ok(true)), Ok(Some(2)));
        assert_eq!(
            search.matching_number(ROW, unavailable),
            Err(Error::UnavailablePredicate)
        );
        for scope in [
            Scope {
                user_id: 8,
                ..SCOPE
            },
            Scope {
                mailbox_id: 20,
                ..SCOPE
            },
            Scope {
                folder_id: 42,
                ..SCOPE
            },
        ] {
            // An out-of-scope row must never even call the message reader.
            assert_eq!(
                search.matching_number(Candidate { scope, ..ROW }, unavailable),
                Ok(None)
            );
        }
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
            let selected = Selection { scope, ..SELECTED };
            assert_eq!(
                plan_search(selected, Uid, AsciiCasemap, &key).unwrap_err(),
                Error::InvalidScope
            );
        }
    }

    #[test]
    fn not_applies_to_the_whole_group_and_or_keeps_both_branches() {
        let keys = [Set(Sequence, "2:*"), SearchKey::Flag(Flag::Seen)];
        let key = Or(&Not(&And(&keys)), &Set(Uid, "*"));
        let search = plan(&key).unwrap();
        for (sequence, uid, seen, expected) in [
            (2, 40, true, None),
            (2, 40, false, Some(2)),
            (1, 10, true, Some(1)),
            (5, 80, true, Some(5)),
        ] {
            let row = Candidate {
                sequence,
                uid: Some(uid),
                ..ROW
            };
            let hit = search.matching_number(row, |predicate| {
                assert_eq!(*predicate, Predicate::Flag(Flag::Seen));
                Ok(seen)
            });
            assert_eq!(hit, Ok(expected));
        }
    }

    #[test]
    fn sets_keep_their_number_space_in_both_commands() {
        let keys = [Set(Sequence, "2:*"), Set(Uid, "40,80")];
        for (space, expected) in [(Sequence, 2), (Uid, 40)] {
            let search = plan_search(SELECTED, space, UnicodeCasemap, &And(&keys)).unwrap();
            assert_eq!(search.matching_number(ROW, unavailable), Ok(Some(expected)));
            for row in [
                Candidate { sequence: 1, ..ROW },
                Candidate {
                    uid: Some(42),
                    ..ROW
                },
                Candidate { uid: None, ..ROW },
            ] {
                assert_eq!(search.matching_number(row, unavailable), Ok(None));
            }
        }
        let no_uid = Candidate { uid: None, ..ROW };
        assert_eq!(
            plan(&All).unwrap().matching_number(no_uid, unavailable),
            Ok(Some(2))
        );
        let uid_search = plan_search(SELECTED, Uid, AsciiCasemap, &All).unwrap();
        assert_eq!(uid_search.matching_number(no_uid, unavailable), Ok(None));
    }

    #[test]
    fn stars_resolve_before_clipping_and_ranges_stay_compressed() {
        let mut stats = Stats::default();
        assert_eq!(
            normalize_set("7:3,1,2,3,5:6,999:*,81:99", Uid, 80, &mut stats),
            Ok(vec![(1, 7), (80, 80)])
        );
        assert_eq!(stats.ranges, 7);
        assert_eq!(
            normalize_set("4294967295:1,*", Uid, u32::MAX, &mut stats),
            Ok(vec![(1, u32::MAX)])
        );
        assert_eq!(normalize_set("1:*", Uid, 0, &mut stats), Ok(vec![]));
        assert_eq!(
            normalize_set("*:4", Sequence, 5, &mut stats),
            Ok(vec![(4, 5)])
        );
        assert_eq!(plan(&Set(Sequence, "6")).unwrap_err(), Error::InvalidSet);
        let missing = plan(&Set(Uid, "81")).unwrap();
        assert_eq!(missing.matching_number(ROW, unavailable), Ok(None));
    }

    #[test]
    fn malformed_members_reject_the_entire_plan_even_in_unused_branches() {
        for raw in [
            "",
            "1,",
            ",1",
            "1,,2",
            "1:0",
            "01",
            "1, 2",
            ":1",
            "2:",
            "1::2",
            "1:2:3",
            "*x",
            "-2",
            "+1",
            "１２",
            "1,4294967296",
        ] {
            for space in [Sequence, Uid] {
                assert_eq!(
                    plan(&Or(&All, &Set(space, raw))).unwrap_err(),
                    Error::InvalidSet,
                    "{raw}"
                );
            }
        }
        assert_eq!(plan(&And(&[])).unwrap_err(), Error::EmptyGroup);
    }

    #[test]
    fn invalid_snapshot_numbers_are_not_hits_under_not() {
        let search = plan(&Not(&Set(Uid, "1"))).unwrap();
        for row in [
            Candidate { sequence: 0, ..ROW },
            Candidate { sequence: 6, ..ROW },
            Candidate {
                uid: Some(0),
                ..ROW
            },
            Candidate {
                uid: Some(81),
                ..ROW
            },
        ] {
            assert_eq!(
                search.matching_number(row, unavailable),
                Err(Error::InvalidSnapshot)
            );
        }
        let empty = Selection {
            max_sequence: 0,
            ..SELECTED
        };
        assert_eq!(
            plan_search(empty, Uid, UnicodeCasemap, &All).unwrap_err(),
            Error::InvalidSnapshot
        );
    }

    #[test]
    fn set_budget_counts_all_raw_members_and_bytes() {
        let raw = vec!["1"; MAX_RANGES].join(",");
        let set = Set(Uid, &raw);
        assert_eq!(plan(&set).unwrap().stats().ranges, MAX_RANGES);
        assert_eq!(
            plan(&Or(&set, &Set(Sequence, "1"))).unwrap_err(),
            Error::SetLimit
        );
        let long = "1".repeat(MAX_SET_BYTES + 1);
        assert_eq!(plan(&Set(Uid, &long)).unwrap_err(), Error::SetLimit);
    }

    #[test]
    fn depth_terms_and_scan_cost_are_independently_bounded() {
        fn nested(levels: usize, key: &SearchKey<'_>) -> Result<Stats, Error> {
            if levels == 0 {
                return plan(key).map(|p| p.stats());
            }
            nested(levels - 1, &Not(key))
        }
        assert_eq!(nested(MAX_DEPTH - 1, &All).unwrap().depth, MAX_DEPTH);
        assert_eq!(nested(MAX_DEPTH, &All), Err(Error::DepthLimit));
        let flat = [All; MAX_TERMS - 1];
        assert_eq!(plan(&And(&flat)).unwrap().stats().terms, MAX_TERMS);
        assert_eq!(plan(&And(&[All; MAX_TERMS])).unwrap_err(), Error::TermLimit);
        let scans = [Text(TextField::Text, b"x"); 16];
        assert_eq!(plan(&And(&scans)).unwrap_err(), Error::CostLimit);
        assert!(plan(&And(&scans[..15])).is_ok());
    }

    #[test]
    fn utf8_controls_and_expanding_case_keys_are_checked_before_execution() {
        for invalid in [b"\xff".as_slice(), b"\xc3", b"\xc0\x80"] {
            assert_eq!(
                plan(&Text(TextField::Body, invalid)).unwrap_err(),
                Error::InvalidUtf8
            );
        }
        for invalid in ["a\0b", "x\r\n", "\u{7f}", "\u{85}"] {
            assert_eq!(
                plan(&Text(TextField::From, invalid.as_bytes())).unwrap_err(),
                Error::InvalidLiteral
            );
        }
        let fits = "中".repeat(MAX_LITERAL_BYTES / 3);
        assert!(plan(&Text(TextField::Subject, fits.as_bytes())).is_ok());
        let too_long = format!("{fits}中");
        assert_eq!(
            plan(&Text(TextField::Subject, too_long.as_bytes())).unwrap_err(),
            Error::LiteralLimit
        );
        let expands = "İ".repeat(MAX_LITERAL_BYTES / 2);
        assert_eq!(
            UnicodeCasemap.fold(expands.as_bytes()),
            Err(Error::LiteralLimit)
        );
        assert!(AsciiCasemap.fold(expands.as_bytes()).is_ok());
        let bytes = [b'a'; MAX_LITERAL_BYTES];
        let keys = [Text(TextField::Subject, &bytes); 9];
        assert_eq!(
            plan(&And(&keys[..8])).unwrap().stats().bytes,
            MAX_TOTAL_BYTES
        );
        assert_eq!(plan(&And(&keys)).unwrap_err(), Error::TotalByteLimit);
    }

    #[test]
    fn collation_is_explicit_and_literal_metacharacters_survive() {
        assert_eq!("I;UNICODE-CASEMAP".parse(), Ok(UnicodeCasemap));
        assert_eq!("i;ascii-casemap".parse(), Ok(AsciiCasemap));
        for name in ["", "unknown", "i;unicode-casemap ", "i;unicode-casemap\0"] {
            assert_eq!(name.parse::<Collation>(), Err(Error::UnsupportedCollation));
        }
        assert_eq!(AsciiCasemap.fold("AbÇ".as_bytes()).unwrap(), "abÇ");
        let original = "Straße ẞ Σς İı 雪 %_\\";
        let search = plan(&Text(TextField::Header("Subject"), original.as_bytes())).unwrap();
        let hit = search.matching_number(ROW, |predicate| {
            assert_eq!(
                *predicate,
                Predicate::Text {
                    field: TextField::Header("Subject"),
                    collation: UnicodeCasemap,
                    original,
                    folded: "strasse ss σσ i\u{307}ı 雪 %_\\".into(),
                }
            );
            Ok(true)
        });
        assert_eq!(hit, Ok(Some(2)));
    }

    #[test]
    fn names_and_calendar_dates_are_validated() {
        assert!(plan(&Text(TextField::Header("X-List"), b"")).is_ok());
        for name in ["", "a:b", "a b", "X\r\nTo", "雪"] {
            assert_eq!(
                plan(&Text(TextField::Header(name), b"x")).unwrap_err(),
                Error::InvalidHeader
            );
        }
        assert!(plan(&SearchKey::Keyword("$Forwarded")).is_ok());
        for name in ["", "a b", "\\Seen", "x]", "a*", "a%"] {
            assert_eq!(
                plan(&SearchKey::Keyword(name)).unwrap_err(),
                Error::InvalidKeyword
            );
        }
        let leap = Date {
            year: 2000,
            month: 2,
            day: 29,
        };
        assert!(plan(&SearchKey::Date(DateKey::Since, leap)).is_ok());
        let invalid = Date { year: 1900, ..leap };
        assert_eq!(
            plan(&SearchKey::Date(DateKey::SentOn, invalid)).unwrap_err(),
            Error::InvalidDate
        );
    }
}
