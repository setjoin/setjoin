#![forbid(unsafe_code)]
//! Bounded Outlook/Exchange KQL syntax. Parsing produces data only.
//!
//! Operators and fields are ASCII case-insensitive. NOT binds tighter than
//! explicit or implicit AND, which binds tighter than OR. Quote literal
//! operators or text containing colons, and escape quotes and backslashes
//! inside phrases with a backslash.

use std::fmt;

pub const MAX_QUERY_BYTES: usize = 4096;
pub const MAX_DEPTH: usize = 8;
pub const MAX_TERMS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    Term(Term),
    Not(Box<Expr>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Term {
    Text(Text),
    From(Text),
    To(Text),
    Subject(Text),
    Category(Text),
    HasAttachment(bool),
    IsRead(bool),
    IsFlagged(bool),
    Received(Comparison<Date>),
    /// Sizes are in bytes. KB, MB, GB and TB use powers of 1024.
    Size(Comparison<u64>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Text {
    Word(String),
    Phrase(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Comparison<T> {
    Equal(T),
    Less(T),
    LessOrEqual(T),
    Greater(T),
    GreaterOrEqual(T),
    BetweenInclusive(T, T),
}

/// Calendar dates accept YYYY-MM-DD or M/D/YYYY. Relative dates are
/// resolved by the caller in the mailbox's time zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Date {
    Calendar { year: u16, month: u8, day: u8 },
    Today,
    Yesterday,
    ThisWeek,
    LastWeek,
    ThisMonth,
    LastMonth,
    ThisYear,
    LastYear,
}

impl Date {
    fn is_statically_after(self, other: Self) -> bool {
        // Relative endpoints require the caller's mailbox clock.
        let calendar = |date| match date {
            Self::Calendar { year, month, day } => Some((year, month, day)),
            _ => None,
        };
        matches!((calendar(self), calendar(other)), (Some(lo), Some(hi)) if lo > hi)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    TooLong,
    ControlCharacter,
    TooDeep,
    TooManyTerms,
    ExpectedTerm,
    ExpectedValue,
    ExpectedSeparator,
    UnmatchedParenthesis,
    UnterminatedPhrase,
    InvalidEscape,
    UnknownField,
    InvalidBoolean,
    InvalidDate,
    InvalidSize,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "KQL query exceeds byte limit",
            Self::ControlCharacter => "control character in KQL query",
            Self::TooDeep => "KQL nesting limit exceeded",
            Self::TooManyTerms => "too many KQL terms",
            Self::ExpectedTerm => "expected a search term",
            Self::ExpectedValue => "expected a nonempty value",
            Self::ExpectedSeparator => "expected a separator between terms",
            Self::UnmatchedParenthesis => "unmatched parenthesis",
            Self::UnterminatedPhrase => "unterminated quoted phrase",
            Self::InvalidEscape => "invalid escape in quoted phrase",
            Self::UnknownField => "unknown KQL field",
            Self::InvalidBoolean => "invalid boolean value",
            Self::InvalidDate => "invalid received date",
            Self::InvalidSize => "invalid message size",
        })
    }
}

impl std::error::Error for ParseError {}

/// Parse a complete query. Each phrase or field predicate counts as one
/// term. Parentheses and unary NOT share the nesting budget.
pub fn parse(input: &str) -> Result<Expr, ParseError> {
    if input.len() > MAX_QUERY_BYTES {
        return Err(ParseError::TooLong);
    }
    if input.chars().any(char::is_control) {
        return Err(ParseError::ControlCharacter);
    }
    let mut parser = Parser {
        rest: input.trim(),
        terms: 0,
    };
    let expr = parser.expression(0)?;
    if !parser.rest.is_empty() {
        return Err(ParseError::UnmatchedParenthesis);
    }
    Ok(expr)
}

struct Parser<'a> {
    rest: &'a str,
    terms: usize,
}

impl<'a> Parser<'a> {
    fn word(&self) -> &'a str {
        self.rest
            .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '"' | ':'))
            .next()
            .unwrap_or_default()
    }

    fn consume(&mut self, prefix: &str) -> bool {
        if let Some(rest) = self.rest.strip_prefix(prefix) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn keyword(&mut self, keyword: &str) -> bool {
        let word = self.word();
        word.eq_ignore_ascii_case(keyword) && self.consume(word)
    }

    // Build flat lists so long chains of binary operators never recurse.
    fn expression(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let first = self.conjunction(depth)?;
        if !self.keyword("OR") {
            return Ok(first);
        }
        let mut alternatives = vec![first];
        loop {
            alternatives.push(self.conjunction(depth)?);
            if !self.keyword("OR") {
                return Ok(Expr::Or(alternatives));
            }
        }
    }

    fn conjunction(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let first = self.unary(depth)?;
        let mut others = Vec::new();
        loop {
            let trimmed = self.rest.trim_start();
            if trimmed.is_empty() || trimmed.starts_with(')') {
                self.rest = trimmed;
                break;
            }
            if trimmed.len() == self.rest.len() {
                return Err(ParseError::ExpectedSeparator);
            }
            self.rest = trimmed;
            if self.word().eq_ignore_ascii_case("OR") {
                break;
            }
            self.keyword("AND");
            others.push(self.unary(depth)?);
        }
        if others.is_empty() {
            Ok(first)
        } else {
            others.insert(0, first);
            Ok(Expr::And(others))
        }
    }

    fn unary(&mut self, depth: usize) -> Result<Expr, ParseError> {
        self.rest = self.rest.trim_start();
        let negate = self.keyword("NOT");
        if negate || self.consume("(") {
            if depth >= MAX_DEPTH {
                return Err(ParseError::TooDeep);
            }
            if negate {
                return Ok(Expr::Not(Box::new(self.unary(depth + 1)?)));
            }
            let group = self.expression(depth + 1)?;
            if !self.consume(")") {
                return Err(ParseError::UnmatchedParenthesis);
            }
            return Ok(group);
        }
        if self.terms >= MAX_TERMS {
            return Err(ParseError::TooManyTerms);
        }
        self.terms += 1;
        self.term().map(Expr::Term)
    }

    fn term(&mut self) -> Result<Term, ParseError> {
        if self.consume("\"") {
            return self.phrase().map(Text::Phrase).map(Term::Text);
        }
        let head = self.bare().ok_or(ParseError::ExpectedTerm)?;
        if !self.consume(":") {
            return Ok(Term::Text(Text::Word(head.to_owned())));
        }
        self.rest = self.rest.trim_start();
        let text = if self.consume("\"") {
            Text::Phrase(self.phrase()?)
        } else {
            Text::Word(self.bare().ok_or(ParseError::ExpectedValue)?.to_owned())
        };
        let (Text::Word(value) | Text::Phrase(value)) = &text;
        match head.to_ascii_lowercase().as_str() {
            "from" => Ok(Term::From(text)),
            "to" => Ok(Term::To(text)),
            "subject" => Ok(Term::Subject(text)),
            "category" => Ok(Term::Category(text)),
            "hasattachment" => boolean(value).map(Term::HasAttachment),
            "isread" => boolean(value).map(Term::IsRead),
            "isflagged" => boolean(value).map(Term::IsFlagged),
            "received" => match comparison(value, date)? {
                Comparison::BetweenInclusive(lo, hi) if lo.is_statically_after(hi) => {
                    Err(ParseError::InvalidDate)
                }
                filter => Ok(Term::Received(filter)),
            },
            "size" => match comparison(value, size)? {
                Comparison::BetweenInclusive(lo, hi) if lo > hi => Err(ParseError::InvalidSize),
                filter => Ok(Term::Size(filter)),
            },
            _ => Err(ParseError::UnknownField),
        }
    }

    fn bare(&mut self) -> Option<&'a str> {
        let word = self.word();
        if word.is_empty()
            || ["AND", "OR", "NOT"]
                .iter()
                .any(|op| word.eq_ignore_ascii_case(op))
        {
            return None;
        }
        self.consume(word);
        Some(word)
    }

    fn phrase(&mut self) -> Result<String, ParseError> {
        let mut chars = self.rest.chars();
        let mut value = String::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    self.rest = chars.as_str();
                    if value.trim().is_empty() {
                        return Err(ParseError::ExpectedValue);
                    }
                    return Ok(value);
                }
                '\\' => match chars.next() {
                    Some(escaped @ ('"' | '\\')) => value.push(escaped),
                    _ => return Err(ParseError::InvalidEscape),
                },
                _ => value.push(c),
            }
        }
        Err(ParseError::UnterminatedPhrase)
    }
}

fn boolean(value: &str) -> Result<bool, ParseError> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Ok(true),
        "false" | "no" | "0" => Ok(false),
        _ => Err(ParseError::InvalidBoolean),
    }
}

fn comparison<T>(
    value: &str,
    scalar: fn(&str) -> Result<T, ParseError>,
) -> Result<Comparison<T>, ParseError> {
    use Comparison::*;
    if let Some(v) = value.strip_prefix(">=") {
        scalar(v).map(GreaterOrEqual)
    } else if let Some(v) = value.strip_prefix("<=") {
        scalar(v).map(LessOrEqual)
    } else if let Some(v) = value.strip_prefix('>') {
        scalar(v).map(Greater)
    } else if let Some(v) = value.strip_prefix('<') {
        scalar(v).map(Less)
    } else if let Some(v) = value.strip_prefix('=') {
        scalar(v).map(Equal)
    } else if let Some((lo, hi)) = value.split_once("..") {
        Ok(BetweenInclusive(scalar(lo)?, scalar(hi)?))
    } else {
        scalar(value).map(Equal)
    }
}

fn size(value: &str) -> Result<u64, ParseError> {
    let digits = value.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit = value.strip_prefix(digits).ok_or(ParseError::InvalidSize)?;
    let multiplier = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "kb" => 1 << 10,
        "mb" => 1 << 20,
        "gb" => 1 << 30,
        "tb" => 1 << 40,
        _ => return Err(ParseError::InvalidSize),
    };
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidSize);
    }
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(multiplier))
        .ok_or(ParseError::InvalidSize)
}

fn date(value: &str) -> Result<Date, ParseError> {
    use ParseError::InvalidDate;
    match value.to_ascii_lowercase().as_str() {
        "today" => return Ok(Date::Today),
        "yesterday" => return Ok(Date::Yesterday),
        "thisweek" | "this week" => return Ok(Date::ThisWeek),
        "lastweek" | "last week" => return Ok(Date::LastWeek),
        "thismonth" | "this month" => return Ok(Date::ThisMonth),
        "lastmonth" | "last month" => return Ok(Date::LastMonth),
        "thisyear" | "this year" => return Ok(Date::ThisYear),
        "lastyear" | "last year" => return Ok(Date::LastYear),
        _ => {}
    }
    let (year, month, day) = if let Some((year, md)) = value.split_once('-') {
        let (month, day) = md.split_once('-').ok_or(InvalidDate)?;
        if month.len() != 2 || day.len() != 2 {
            return Err(InvalidDate);
        }
        (year, month, day)
    } else {
        let (month, dy) = value.split_once('/').ok_or(InvalidDate)?;
        let (day, year) = dy.split_once('/').ok_or(InvalidDate)?;
        (year, month, day)
    };
    if year.len() != 4
        || month.len() > 2
        || day.len() > 2
        || ![year, month, day]
            .iter()
            .all(|part| part.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(InvalidDate);
    }
    let year: u16 = year.parse().map_err(|_| InvalidDate)?;
    let month: u8 = month.parse().map_err(|_| InvalidDate)?;
    let day: u8 = day.parse().map_err(|_| InvalidDate)?;
    let max_day = match month {
        2 if year.is_multiple_of(400) || (year.is_multiple_of(4) && !year.is_multiple_of(100)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return Err(InvalidDate),
    };
    if year == 0 || day == 0 || day > max_day {
        return Err(InvalidDate);
    }
    Ok(Date::Calendar { year, month, day })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(value: &str) -> Expr {
        Expr::Term(Term::Text(Text::Word(value.into())))
    }

    #[test]
    fn field_names_and_flags_are_case_insensitive() {
        for (query, term) in [
            (
                "FRom:alice@example.org",
                Term::From(Text::Word("alice@example.org".into())),
            ),
            (r#"to: "李 明""#, Term::To(Text::Phrase("李 明".into()))),
            ("subject:Notice", Term::Subject(Text::Word("Notice".into()))),
            (
                r#"category:"Red Team""#,
                Term::Category(Text::Phrase("Red Team".into())),
            ),
            ("hasattachment:YeS", Term::HasAttachment(true)),
            ("isread:false", Term::IsRead(false)),
            ("ISFLAGGED:1", Term::IsFlagged(true)),
        ] {
            assert_eq!(parse(query), Ok(Expr::Term(term)), "{query}");
        }
    }

    #[test]
    fn phrases_preserve_punctuation_escapes_and_keyword_literals() {
        assert_eq!(
            parse(r#"subject:"A (B): \"C\" \\ OR" "NOT""#),
            Ok(Expr::And(vec![
                Expr::Term(Term::Subject(Text::Phrase(r#"A (B): "C" \ OR"#.into()))),
                Expr::Term(Term::Text(Text::Phrase("NOT".into()))),
            ]))
        );
    }

    #[test]
    fn not_precedes_and_including_implicit_and_then_or() {
        assert_eq!(
            parse("Android or Order AND NOT(Notices oR brand) candy"),
            Ok(Expr::Or(vec![
                word("Android"),
                Expr::And(vec![
                    word("Order"),
                    Expr::Not(Box::new(Expr::Or(vec![word("Notices"), word("brand")]))),
                    word("candy"),
                ]),
            ]))
        );
    }

    #[test]
    fn sizes_use_checked_binary_units_and_inclusive_ranges() {
        for (query, value) in [
            ("size:0", Comparison::Equal(0)),
            ("size:=123B", Comparison::Equal(123)),
            ("size:>1kb", Comparison::Greater(1024)),
            ("size:<=2MB", Comparison::LessOrEqual(2 << 20)),
            (
                "size:1GB..1TB",
                Comparison::BetweenInclusive(1 << 30, 1 << 40),
            ),
        ] {
            assert_eq!(parse(query), Ok(Expr::Term(Term::Size(value))));
        }
    }

    #[test]
    fn received_accepts_calendar_and_relative_dates() {
        let day = Date::Calendar {
            year: 2024,
            month: 2,
            day: 29,
        };
        for (query, value) in [
            ("received:>=2024-02-29", Comparison::GreaterOrEqual(day)),
            ("received:<2/29/2024", Comparison::Less(day)),
            (
                "received:yesterday..today",
                Comparison::BetweenInclusive(Date::Yesterday, Date::Today),
            ),
            (r#"received:"last week""#, Comparison::Equal(Date::LastWeek)),
        ] {
            assert_eq!(parse(query), Ok(Expr::Term(Term::Received(value))));
        }
    }

    #[test]
    fn inclusive_ranges_compare_normalized_bytes_and_calendar_dates() {
        for query in ["size:100..50", "size:1MB..1023KB"] {
            assert_eq!(parse(query), Err(ParseError::InvalidSize), "{query}");
        }
        for query in [
            "received:2025-12-31..2020-01-01",
            "received:3/1/2024..2024-02-29",
            "received:2024-02-29..2/28/2024",
        ] {
            assert_eq!(parse(query), Err(ParseError::InvalidDate), "{query}");
        }
        for query in [
            "size:1024..1KB",
            "received:2024-02-29..2/29/2024",
            "received:12/31/2024..1/1/2025",
            "received:2024-01-01..today",
            "received:yesterday..2024-01-01",
        ] {
            assert!(parse(query).is_ok(), "{query}");
        }
    }

    #[test]
    fn invalid_filters_never_fall_back_to_free_text() {
        for (query, error) in [
            ("body:test", ParseError::UnknownField),
            ("isread:maybe", ParseError::InvalidBoolean),
            ("isflagged:2", ParseError::InvalidBoolean),
            ("hasattachment:", ParseError::ExpectedValue),
            ("from: AND x", ParseError::ExpectedValue),
            ("received:1900-02-29", ParseError::InvalidDate),
            ("received:2024-04-31", ParseError::InvalidDate),
            ("received:00/10/2024", ParseError::InvalidDate),
            ("received:today..", ParseError::InvalidDate),
            ("size:-1", ParseError::InvalidSize),
            ("size:1..2..3", ParseError::InvalidSize),
            ("size:>=1..2", ParseError::InvalidSize),
            ("size:1XB", ParseError::InvalidSize),
            ("size:18446744073709551616", ParseError::InvalidSize),
            ("size:18014398509481984KB", ParseError::InvalidSize),
        ] {
            assert_eq!(parse(query), Err(error), "{query}");
        }
    }

    #[test]
    fn requires_complete_expressions_and_balanced_quotes() {
        for query in [
            "",
            "   ",
            "()",
            "(x",
            "x)",
            "AND x",
            "x OR",
            "x AND OR y",
            "NOT",
            "(x AND)",
            "x NOT",
            "x ( )",
            ":x",
            "to:from:x",
            "x:(",
            r#""""#,
            r#"from:"  ""#,
            r#""unfinished"#,
            r#""x\"#,
            r#""\q""#,
            r#""x"junk"#,
            r#"a"b""#,
        ] {
            assert!(parse(query).is_err(), "{query:?}");
        }
    }

    #[test]
    fn byte_limit_counts_utf8_and_padding_before_trimming() {
        let max = "é".repeat(MAX_QUERY_BYTES / 2);
        assert!(parse(&max).is_ok());
        assert_eq!(parse(&format!(" {max}")), Err(ParseError::TooLong));
    }

    #[test]
    fn rejects_controls_even_at_edges_and_inside_phrases() {
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}') {
            for query in [format!("{c}x"), format!("x{c}"), format!("to:\"a{c}b\"")] {
                assert_eq!(parse(&query), Err(ParseError::ControlCharacter));
            }
        }
    }

    #[test]
    fn nesting_budget_is_shared_and_restored_between_siblings() {
        let group = format!("{}x{}", "(".repeat(8), ")".repeat(8));
        assert!(parse(&format!("{group} OR {group}")).is_ok());
        assert_eq!(parse(&format!("({group})")), Err(ParseError::TooDeep));
        assert_eq!(parse(&format!("NOT {group}")), Err(ParseError::TooDeep));
        assert!(parse(&format!("{}x", "NOT ".repeat(8))).is_ok());
        assert_eq!(parse(&"NOT ".repeat(1024)), Err(ParseError::TooDeep));
        assert_eq!(
            parse(&"(".repeat(MAX_QUERY_BYTES)),
            Err(ParseError::TooDeep)
        );
    }

    #[test]
    fn term_budget_is_global_across_groups_and_operators() {
        let half = [r#"subject:"one two""#; 32].join(" OR ");
        let max = format!("({half}) AND NOT ({half})");
        assert!(parse(&max).is_ok());
        assert_eq!(parse(&format!("{max} x")), Err(ParseError::TooManyTerms));
        assert_eq!(
            parse(&["x"; 65].join(" AND ")),
            Err(ParseError::TooManyTerms)
        );
    }
}
