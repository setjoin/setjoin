//! In-memory subset of Exchange OPATH RecipientFilter.
//!
//! Comparisons take quoted text. Double the enclosing quote to include it.
//! Text accepts letters, numbers, spaces and the punctuation in names such
//! as `O'Brien`, `R&D` and `North-1/A`, plus dots, commas and underscores.
//! Names and operators ignore ASCII case. Values use Unicode lowercase
//! without locale-specific collation. Only `-like` recognizes `*` (zero or
//! more characters). The regex spelling `.*` is rejected. No PowerShell
//! expansion, regular expressions or I/O.
//! Precedence, highest first, is comparison, `-not`, `-and`, `-or`.

use std::fmt;

pub const MAX_FILTER_BYTES: usize = 4096;
pub const MAX_ATTRIBUTE_BYTES: usize = 4096;
pub const MAX_LITERAL_BYTES: usize = 512;
pub const MAX_DEPTH: usize = 16;
pub const MAX_COMPARISONS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Attribute {
    Department,
    Company,
    Office,
    City,
    Title,
    RecipientTypeDetails,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operator {
    Eq,
    Ne,
    Like,
}

/// Validated comparisons store lowercase literals with doubled quotes decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Compare(Attribute, Operator, String),
    Not(Box<Expr>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
}

/// Only the parser can construct an evaluable tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientFilter(Expr);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    TooLong,
    TooDeep,
    TooManyComparisons,
    UnknownAttribute,
    UnknownOperator,
    InvalidLiteral,
    InvalidSyntax,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "recipient filter or literal too long",
            Self::TooDeep => "recipient filter nesting limit exceeded",
            Self::TooManyComparisons => "too many recipient filter comparisons",
            Self::UnknownAttribute => "unsupported recipient attribute",
            Self::UnknownOperator => "unsupported recipient filter operator",
            Self::InvalidLiteral => "invalid recipient filter literal",
            Self::InvalidSyntax => "invalid recipient filter syntax",
        })
    }
}

impl std::error::Error for ParseError {}

/// Parse the entire input, counting parentheses and unary negations together.
pub fn parse(input: &str) -> Result<RecipientFilter, ParseError> {
    if input.len() > MAX_FILTER_BYTES {
        return Err(ParseError::TooLong);
    }
    let mut parser = Parser {
        rest: input.trim_ascii_start(),
        comparisons: 0,
    };
    let expr = parser.or(0)?;
    if !parser.rest.is_empty() {
        return Err(ParseError::InvalidSyntax);
    }
    Ok(RecipientFilter(expr))
}

struct Parser<'a> {
    rest: &'a str,
    comparisons: usize,
}

impl Parser<'_> {
    // Flat chains stay flat in the AST, including during evaluation and drop.
    fn or(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let first = self.and(depth)?;
        if !self.keyword("-or") {
            return Ok(first);
        }
        let mut terms = vec![first, self.and(depth)?];
        while self.keyword("-or") {
            terms.push(self.and(depth)?);
        }
        Ok(Expr::Or(terms))
    }

    fn and(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let first = self.unary(depth)?;
        if !self.keyword("-and") {
            return Ok(first);
        }
        let mut terms = vec![first, self.unary(depth)?];
        while self.keyword("-and") {
            terms.push(self.unary(depth)?);
        }
        Ok(Expr::And(terms))
    }

    fn keyword(&mut self, word: &str) -> bool {
        let Some((head, tail)) = self.rest.split_at_checked(word.len()) else {
            return false;
        };
        if !head.eq_ignore_ascii_case(word)
            || !tail.starts_with(|c: char| c.is_ascii_whitespace() || c == '(')
        {
            return false;
        }
        self.rest = tail.trim_ascii_start();
        true
    }

    fn unary(&mut self, depth: usize) -> Result<Expr, ParseError> {
        if depth > MAX_DEPTH {
            return Err(ParseError::TooDeep);
        }
        if self.keyword("-not") {
            return Ok(Expr::Not(Box::new(self.unary(depth + 1)?)));
        }
        if let Some(rest) = self.rest.strip_prefix('(') {
            self.rest = rest.trim_ascii_start();
            let expr = self.or(depth + 1)?;
            self.rest = self
                .rest
                .strip_prefix(')')
                .ok_or(ParseError::InvalidSyntax)?
                .trim_ascii_start();
            return Ok(expr);
        }
        self.comparison()
    }

    fn comparison(&mut self) -> Result<Expr, ParseError> {
        self.comparisons += 1;
        if self.comparisons > MAX_COMPARISONS {
            return Err(ParseError::TooManyComparisons);
        }
        let space = |c: char| c.is_ascii_whitespace();
        let (name, rest) = self
            .rest
            .split_once(space)
            .ok_or(ParseError::InvalidSyntax)?;
        let attr = match name.to_ascii_lowercase().as_str() {
            "department" => Attribute::Department,
            "company" => Attribute::Company,
            "office" => Attribute::Office,
            "city" => Attribute::City,
            "title" => Attribute::Title,
            "recipienttypedetails" => Attribute::RecipientTypeDetails,
            _ => return Err(ParseError::UnknownAttribute),
        };
        let (op, rest) = rest
            .trim_ascii_start()
            .split_once(space)
            .ok_or(ParseError::InvalidSyntax)?;
        let op = match op.to_ascii_lowercase().as_str() {
            "-eq" => Operator::Eq,
            "-ne" => Operator::Ne,
            "-like" => Operator::Like,
            _ => return Err(ParseError::UnknownOperator),
        };
        self.rest = rest.trim_ascii_start();
        Ok(Expr::Compare(attr, op, self.literal(op)?))
    }

    fn literal(&mut self, op: Operator) -> Result<String, ParseError> {
        let mut chars = self.rest.chars();
        let Some(quote @ ('\'' | '"')) = chars.next() else {
            return Err(ParseError::InvalidLiteral);
        };
        let mut value = String::new();
        while let Some(c) = chars.next() {
            if c == quote {
                if !chars.as_str().starts_with(quote) {
                    if value.trim().is_empty() {
                        return Err(ParseError::InvalidLiteral);
                    }
                    self.rest = chars.as_str().trim_ascii_start();
                    return Ok(value.to_lowercase());
                }
                chars.next();
            } else if c == '*' {
                if op != Operator::Like || value.ends_with('.') {
                    return Err(ParseError::InvalidLiteral);
                }
            } else if !c.is_alphanumeric()
                && !matches!(c, ' ' | '-' | '_' | '.' | ',' | '/' | '&' | '\'')
            {
                return Err(ParseError::InvalidLiteral);
            }
            value.push(c);
            if value.len() > MAX_LITERAL_BYTES {
                return Err(ParseError::TooLong);
            }
        }
        Err(ParseError::InvalidLiteral)
    }
}

impl RecipientFilter {
    pub fn expression(&self) -> &Expr {
        &self.0
    }

    /// Look up each attribute on the same recipient. Only a definite true
    /// matches. Missing, empty or oversized values stay unknown under negation.
    pub fn matches<'a>(&self, lookup: impl Fn(Attribute) -> Option<&'a str>) -> bool {
        evaluate(&self.0, &lookup) == Some(true)
    }
}

fn evaluate<'a>(expr: &Expr, lookup: &impl Fn(Attribute) -> Option<&'a str>) -> Option<bool> {
    match expr {
        Expr::Compare(attr, op, literal) => {
            let raw = lookup(*attr)?;
            if raw.len() > MAX_ATTRIBUTE_BYTES || raw.trim().is_empty() {
                return None;
            }
            let value = raw.to_lowercase();
            Some(match op {
                Operator::Eq => value == *literal,
                Operator::Ne => value != *literal,
                Operator::Like => like(&value, literal),
            })
        }
        Expr::Not(inner) => evaluate(inner, lookup).map(|v| !v),
        Expr::And(terms) | Expr::Or(terms) => {
            // False decides AND, true decides OR. Otherwise preserve unknown.
            let decisive = matches!(expr, Expr::Or(_));
            let mut result = Some(!decisive);
            for term in terms {
                match evaluate(term, lookup) {
                    Some(v) if v == decisive => return Some(v),
                    None => result = None,
                    _ => {}
                }
            }
            result
        }
    }
}

// Anchor both ends first, then consume interior pieces in order without
// overlap. Each search advances through the remaining input, never backtracks.
fn like(value: &str, pattern: &str) -> bool {
    let mut parts = pattern.split('*');
    let (Some(prefix), Some(suffix)) = (parts.next(), parts.next_back()) else {
        return value == pattern;
    };
    let Some(mut remaining) = value
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
    else {
        return false;
    };
    for piece in parts {
        let Some((_, tail)) = remaining.split_once(piece) else {
            return false;
        };
        remaining = tail;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipient(attr: Attribute) -> Option<&'static str> {
        match attr {
            Attribute::Department => Some("R&D"),
            Attribute::Company => Some("O'Brien"),
            Attribute::Office => Some("Paris-2"),
            Attribute::City => Some("Zürich"),
            Attribute::Title => None,
            Attribute::RecipientTypeDetails => Some("UserMailbox"),
        }
    }

    #[test]
    fn exchange_filter_translates_to_typed_comparisons() {
        let filter = parse(
            "((RecipientTypeDetails -eq 'UserMailbox') -and\n\
              (DEPARTMENT -EQ 'R&D') -AnD -not(Company -ne 'O''Brien'))",
        )
        .unwrap();
        assert_eq!(
            filter.expression(),
            &Expr::And(vec![
                Expr::Compare(
                    Attribute::RecipientTypeDetails,
                    Operator::Eq,
                    "usermailbox".into()
                ),
                Expr::Compare(Attribute::Department, Operator::Eq, "r&d".into()),
                Expr::Not(Box::new(Expr::Compare(
                    Attribute::Company,
                    Operator::Ne,
                    "o'brien".into()
                ))),
            ])
        );
        assert!(filter.matches(recipient));
        assert!(!filter.matches(|attr| match attr {
            Attribute::RecipientTypeDetails => Some("SharedMailbox"),
            _ => recipient(attr),
        }));
    }

    #[test]
    fn quotes_case_and_spaces_are_data() {
        let filter = parse(" \tCity -eQ \"ZÜRICH\" -and Office -LiKe 'pa*2' \r\n").unwrap();
        assert!(filter.matches(recipient));
        let filter = parse(r#"Title -eq "The ""Boss"" -or VP""#).unwrap();
        assert!(filter.matches(|_| Some("The \"Boss\" -or VP")));
        assert!(!filter.matches(|_| Some("VP")));
        assert!(parse("Company -ne ' O''Brien'").unwrap().matches(recipient));
    }

    #[test]
    fn precedence_grouping_and_negation() {
        for (input, expected) in [
            (
                "Office -eq 'Paris-2' -or City -eq 'Bern' -and Company -eq 'Other'",
                true,
            ),
            (
                "(Office -eq 'Paris-2' -or City -eq 'Bern') -and Company -eq 'Other'",
                false,
            ),
            ("-not City -eq 'Bern' -and Company -eq 'Other'", false),
            ("-not (City -eq 'Bern' -and Company -eq 'Other')", true),
            ("-NoT -not (Department -eq 'R&D')", true),
        ] {
            assert_eq!(
                parse(input).unwrap().matches(recipient),
                expected,
                "{input}"
            );
        }
    }

    #[test]
    fn missing_values_remain_unknown_until_a_branch_decides_the_result() {
        let oversized = "x".repeat(MAX_ATTRIBUTE_BYTES + 1);
        for input in [
            "Title -ne 'Director'",
            "Title -like '*'",
            "-not (Title -eq 'Director')",
            "-not (Title -like 'D*' -or City -eq 'Bern')",
            "-not (Title -eq 'Director' -and City -ne 'Bern')",
        ] {
            for missing in [None, Some(""), Some("   "), Some(oversized.as_str())] {
                assert!(
                    !parse(input).unwrap().matches(|attr| {
                        if attr == Attribute::Title {
                            missing
                        } else {
                            recipient(attr)
                        }
                    }),
                    "{input}"
                );
            }
        }
        assert!(parse("Title -eq 'Director' -or City -ne 'Bern'")
            .unwrap()
            .matches(recipient));
        assert!(parse("-not (Title -eq 'Director' -and City -eq 'Bern')")
            .unwrap()
            .matches(recipient));
    }

    #[test]
    fn short_circuits_only_after_parsing_every_operand() {
        for (op, expected) in [("-or", true), ("-and", false)] {
            let comparison = if expected { "-eq" } else { "-ne" };
            let prefix = format!("Company {comparison} 'O''Brien' {op}");
            assert!(parse(&format!("{prefix} Unknown -eq 'x'")).is_err());
            let filter = parse(&format!("{prefix} City -eq 'Bern'")).unwrap();
            assert_eq!(
                filter.matches(|attr| {
                    assert_eq!(attr, Attribute::Company);
                    recipient(attr)
                }),
                expected
            );
        }
    }

    #[test]
    fn wildcards_are_anchored_and_do_not_overlap() {
        for (pattern, value, expected) in [
            ("*", "R&D", true),
            ("*東京*", "東東京西", true),
            ("ab*cd", "abcd", true),
            ("a**b*c*", "aaBcc", true),
            ("*ab*cd", "abcdx", false),
            ("ab*", "zab", false),
            ("ab*bc", "abc", false),
            ("*ab*ab*", "ab", false),
            ("A.B", "axb", false),
            ("A.B", "a.b", true),
        ] {
            let filter = parse(&format!("Title -like '{pattern}'")).unwrap();
            assert_eq!(
                filter.matches(|_| Some(value)),
                expected,
                "{pattern} {value}"
            );
        }
    }

    #[test]
    fn small_globs_agree_with_exhaustive_wildcard_expansion() {
        // Test-only reference tries every possible length for each star.
        fn reference(value: &[u8], pattern: &[u8]) -> bool {
            match pattern {
                [] => value.is_empty(),
                [b'*', rest @ ..] => (0..=value.len()).any(|n| reference(&value[n..], rest)),
                [head, rest @ ..] => value.first() == Some(head) && reference(&value[1..], rest),
            }
        }
        fn words(alphabet: &str, length: usize) -> Vec<String> {
            let mut words = vec![String::new()];
            for len in 0..length {
                let more = words
                    .iter()
                    .filter(|word| word.len() == len)
                    .flat_map(|word| alphabet.chars().map(move |c| format!("{word}{c}")))
                    .collect::<Vec<_>>();
                words.extend(more);
            }
            words
        }
        let values = words("ab", 4);
        for pattern in words("ab*", 4) {
            for value in &values {
                assert_eq!(
                    like(value, &pattern),
                    reference(value.as_bytes(), pattern.as_bytes()),
                    "{pattern} {value}"
                );
            }
        }
    }

    #[test]
    fn rejects_unsupported_attributes_and_operators() {
        for input in [
            "Password -eq 'x'",
            "DepartmentName -eq 'x'",
            "user.City -eq 'x'",
            "Cıty -eq 'x'",
        ] {
            assert_eq!(parse(input), Err(ParseError::UnknownAttribute));
        }
        for op in ["-match", "-notlike", "-eqx", "-contains", "-gt", "=", "eq"] {
            assert_eq!(
                parse(&format!("City {op} 'x'")),
                Err(ParseError::UnknownOperator)
            );
        }
    }

    #[test]
    fn rejects_scripts_regex_and_malformed_input_without_echoing_it() {
        for input in [
            "",
            " \t",
            "()",
            "(",
            "City",
            "-not",
            "-notCity -eq 'x'",
            "City -eq Bern",
            "City -eq $null",
            "City -eq ''",
            "City -eq '  '",
            "City -eq 'x",
            "City -eq 'x''",
            "City -eq 'x\"",
            "City -eq 'x' 'y'",
            "(City -eq 'x'",
            "City -eq 'x')",
            "City -eq 'x' -and",
            "City -eq 'x' -xor City -eq 'y'",
            "City -eq 'x' -orCity -eq 'y'",
            "City -eq 'x' -or ()",
            "City -eq 'x' garbage",
            "City -eq 'x'; Get-User",
            "City -eq 'x' | Invoke-Expression",
            "{City -eq 'x'}",
            "City -eq 'x; exit'",
            "City -eq \"$(Get-User)\"",
            "City -eq '$env:HOME'",
            "City -eq 'a\x60b'",
            "City -eq 'x\0'",
            "City -eq 'x\ny'",
            "City -eq 'x'\0",
            "Title -like '.*'",
            "Title -like '^(a+)+$'",
            "Title -like '[A-Z]*'",
            "Title -like 'a|b'",
            "Title -like 'a?'",
            "Title -like '\\w+'",
            "Title -ne '*'",
        ] {
            assert!(parse(input).is_err(), "{input:?}");
        }
        let error = parse("City -eq 'sensitive;payload'").unwrap_err();
        assert!(!error.to_string().contains("sensitive"));
    }

    #[test]
    fn byte_limits_include_whitespace_and_multibyte_text() {
        let valid = "City -eq 'x'";
        let padded = format!("{valid:MAX_FILTER_BYTES$}");
        assert!(parse(&padded).is_ok());
        assert_eq!(parse(&format!("{padded} ")), Err(ParseError::TooLong));
        let literal = "é".repeat(MAX_LITERAL_BYTES / 2);
        assert!(parse(&format!("City -eq '{literal}'"))
            .unwrap()
            .matches(|_| Some(&literal)));
        assert_eq!(
            parse(&format!("City -eq '{literal}x'")),
            Err(ParseError::TooLong)
        );
    }

    #[test]
    fn parentheses_and_negation_share_a_depth_budget() {
        for groups in 0..=MAX_DEPTH {
            let input = format!(
                "{}{}City -eq 'x'{}",
                "(".repeat(groups),
                "-not ".repeat(MAX_DEPTH - groups),
                ")".repeat(groups)
            );
            let filter = parse(&input).unwrap();
            assert_eq!(
                filter.matches(|_| Some("x")),
                (MAX_DEPTH - groups).is_multiple_of(2)
            );
            assert_eq!(parse(&format!("({input})")), Err(ParseError::TooDeep));
            assert_eq!(parse(&format!("-not {input}")), Err(ParseError::TooDeep));
        }
        assert_eq!(
            parse(&"(".repeat(MAX_FILTER_BYTES)),
            Err(ParseError::TooDeep)
        );
    }

    #[test]
    fn flat_chains_are_bounded_across_boolean_groups() {
        for op in [" -and ", " -or "] {
            let input = vec!["City -eq 'x'"; MAX_COMPARISONS].join(op);
            let filter = parse(&input).unwrap();
            assert!(filter.matches(|_| Some("x")));
            assert!(!filter.matches(|_| Some("y")));
            assert_eq!(
                parse(&format!("({input}) -or City -eq 'y'")),
                Err(ParseError::TooManyComparisons)
            );
        }
    }
}
