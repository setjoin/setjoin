//! Allocation-free admission for a subset of SCIM 2.0 User filters (RFC 7644 §3.4.2.2).
//! The caller supplies a live, independently authorized binding and the target.
//! This checks the whole expression without retaining literals or producing SQL.
//! A successful check grants no authority to execute or reinterpret the input.
//!
//! User attributes follow the directory's unqualified filter names. Inside
//! emails[...] and phoneNumbers[...] only relative subattributes are valid.
//! Text requires a quoted JSON string, active and primary take booleans, and
//! id takes positive decimal i64 values (also accepted as quoted digits).
//! Operators and names ignore ASCII case. The scope comparison is exact.
#![forbid(unsafe_code)]

use std::str::Chars;

pub const MAX_FILTER_BYTES: usize = 4096;
pub const MAX_DEPTH: usize = 16;
pub const MAX_NODES: usize = 128;
pub const MAX_PREDICATES: usize = 64;
/// RFC 7644 valFilter permits groups but no further valuePath.
pub const MAX_VALUE_PATH_DEPTH: usize = 1;
pub const MAX_LITERAL_BYTES: usize = 512;
pub const MAX_SCOPE_BYTES: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope<'a> {
    pub tenant_id: i64,
    /// One case-sensitive scope identifier from verified claims. Never pass a token.
    pub bearer_scope: &'a str,
}

impl Scope<'_> {
    fn valid(self) -> bool {
        self.tenant_id > 0
            && self.bearer_scope.len() <= MAX_SCOPE_BYTES
            && self.bearer_scope.bytes().any(|b| b.is_ascii_alphanumeric())
            && self
                .bearer_scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-' | b'/'))
    }
}

/// Inclusive bounds. Only max_value_path_depth may be zero (disable paths).
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub max_filter_bytes: usize,
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_predicates: usize,
    pub max_value_path_depth: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_filter_bytes: MAX_FILTER_BYTES,
            max_depth: MAX_DEPTH,
            max_nodes: MAX_NODES,
            max_predicates: MAX_PREDICATES,
            max_value_path_depth: MAX_VALUE_PATH_DEPTH,
        }
    }
}

/// A predicate has depth one. Each group, not(...), valuePath and binary
/// connective adds one node and one level above its deepest child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilterStats {
    pub depth: usize,
    pub nodes: usize,
    pub predicates: usize,
    pub value_path_depth: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterError {
    Unauthorized,
    InvalidPolicy,
    TooLong,
    TooDeep,
    TooManyNodes,
    TooManyPredicates,
    ValuePathDepth,
    UnknownAttribute,
    UnsupportedOperator,
    InvalidLiteral,
    InvalidSyntax,
}

use FilterError::*;

/// Check the binding before even inspecting the size of the filter.
pub fn validate_filter(
    authorized: Scope<'_>,
    target: Scope<'_>,
    policy: Policy,
    filter: &str,
) -> Result<FilterStats, FilterError> {
    if !authorized.valid() || target != authorized {
        return Err(Unauthorized);
    }
    if !(1..=MAX_FILTER_BYTES).contains(&policy.max_filter_bytes)
        || !(1..=MAX_DEPTH).contains(&policy.max_depth)
        || !(1..=MAX_NODES).contains(&policy.max_nodes)
        || !(1..=MAX_PREDICATES).contains(&policy.max_predicates)
        || policy.max_value_path_depth > MAX_VALUE_PATH_DEPTH
    {
        return Err(InvalidPolicy);
    }
    if filter.len() > policy.max_filter_bytes {
        return Err(TooLong);
    }
    let mut parser = Parser {
        rest: filter.trim_matches(' '),
        policy,
        nodes: 0,
        predicates: 0,
        value_path_depth: 0,
    };
    let depth = parser.or(Context::User, policy.max_depth)?;
    if !parser.rest.is_empty() {
        return Err(InvalidSyntax);
    }
    Ok(FilterStats {
        depth,
        nodes: parser.nodes,
        predicates: parser.predicates,
        value_path_depth: parser.value_path_depth,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    User,
    Emails,
    Phones,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Text,
    Boolean,
    Id,
}

fn one_of(word: &str, choices: &[&str]) -> bool {
    choices.iter().any(|s| word.eq_ignore_ascii_case(s))
}

// Match complete paths. A relative name never falls back to the User schema.
fn attribute(context: Context, name: &str) -> Result<Kind, FilterError> {
    if context != Context::User {
        return if one_of(name, &["value", "type"]) {
            Ok(Kind::Text)
        } else if context == Context::Emails && name.eq_ignore_ascii_case("primary") {
            Ok(Kind::Boolean)
        } else {
            Err(UnknownAttribute)
        };
    }
    if name.eq_ignore_ascii_case("active") {
        Ok(Kind::Boolean)
    } else if name.eq_ignore_ascii_case("id") {
        Ok(Kind::Id)
    } else if one_of(
        name,
        &[
            "userName",
            "externalId",
            "displayName",
            "name.givenName",
            "name.familyName",
            "emails",
            "emails.value",
            "title",
            "phoneNumbers.value",
        ],
    ) {
        Ok(Kind::Text)
    } else {
        Err(UnknownAttribute)
    }
}

struct Parser<'a> {
    rest: &'a str,
    policy: Policy,
    nodes: usize,
    predicates: usize,
    value_path_depth: usize,
}

fn increment(value: usize, limit: usize, error: FilterError) -> Result<usize, FilterError> {
    value.checked_add(1).filter(|n| *n <= limit).ok_or(error)
}

impl<'a> Parser<'a> {
    fn node(&mut self) -> Result<(), FilterError> {
        self.nodes = increment(self.nodes, self.policy.max_nodes, TooManyNodes)?;
        Ok(())
    }

    fn word(&mut self) -> Result<&'a str, FilterError> {
        let end = self
            .rest
            .find([' ', '(', ')', '[', ']'])
            .unwrap_or(self.rest.len());
        let (word, rest) = self.rest.split_at_checked(end).ok_or(InvalidSyntax)?;
        if word.is_empty() {
            return Err(InvalidSyntax);
        }
        self.rest = rest;
        Ok(word)
    }

    fn space(&mut self) -> Result<(), FilterError> {
        self.rest = self
            .rest
            .strip_prefix(' ')
            .ok_or(InvalidSyntax)?
            .trim_start_matches(' ');
        Ok(())
    }

    fn connective(&mut self, op: &str) -> bool {
        let Some(rest) = self.rest.strip_prefix(' ') else {
            return false;
        };
        let Some((word, tail)) = rest.trim_start_matches(' ').split_once(' ') else {
            return false;
        };
        if !word.eq_ignore_ascii_case(op) {
            return false;
        }
        self.rest = tail.trim_start_matches(' ');
        true
    }

    // Fold left-associative chains iteratively. Compute the height of the
    // implied tree even when parsing it required no recursive calls.
    fn or(&mut self, context: Context, budget: usize) -> Result<usize, FilterError> {
        let mut height = self.and(context, budget)?;
        while self.connective("or") {
            self.node()?;
            let right = self.and(context, budget)?;
            height = increment(height.max(right), budget, TooDeep)?;
        }
        Ok(height)
    }

    fn and(&mut self, context: Context, budget: usize) -> Result<usize, FilterError> {
        let mut height = self.atom(context, budget)?;
        while self.connective("and") {
            self.node()?;
            let right = self.atom(context, budget)?;
            height = increment(height.max(right), budget, TooDeep)?;
        }
        Ok(height)
    }

    fn atom(&mut self, context: Context, budget: usize) -> Result<usize, FilterError> {
        self.node()?;
        if self.rest.starts_with('(') {
            return self.group(context, budget, '(', ')');
        }
        let name = self.word()?;
        if name.eq_ignore_ascii_case("not") {
            self.rest = self.rest.trim_start_matches(' ');
            return self.group(context, budget, '(', ')');
        }
        if self.rest.starts_with('[') {
            if context != Context::User || self.policy.max_value_path_depth == 0 {
                return Err(ValuePathDepth);
            }
            let child = if name.eq_ignore_ascii_case("emails") {
                Context::Emails
            } else if name.eq_ignore_ascii_case("phoneNumbers") {
                Context::Phones
            } else {
                return Err(UnknownAttribute);
            };
            self.value_path_depth = 1;
            return self.group(child, budget, '[', ']');
        }
        self.predicate(attribute(context, name)?)?;
        Ok(1)
    }

    fn group(
        &mut self,
        context: Context,
        budget: usize,
        open: char,
        close: char,
    ) -> Result<usize, FilterError> {
        let child_budget = budget.checked_sub(1).filter(|n| *n > 0).ok_or(TooDeep)?;
        self.rest = self
            .rest
            .strip_prefix(open)
            .ok_or(InvalidSyntax)?
            .trim_start_matches(' ');
        let height = self.or(context, child_budget)?;
        self.rest = self
            .rest
            .trim_start_matches(' ')
            .strip_prefix(close)
            .ok_or(InvalidSyntax)?;
        increment(height, budget, TooDeep)
    }

    fn predicate(&mut self, kind: Kind) -> Result<(), FilterError> {
        self.predicates = increment(
            self.predicates,
            self.policy.max_predicates,
            TooManyPredicates,
        )?;
        self.space()?;
        let op = self.word()?;
        if op.eq_ignore_ascii_case("pr") {
            return Ok(());
        }
        let substring = one_of(op, &["co", "sw", "ew"]);
        if !(one_of(op, &["eq", "ne"])
            || (kind == Kind::Text && substring)
            || (kind != Kind::Boolean && one_of(op, &["gt", "ge", "lt", "le"])))
        {
            return Err(UnsupportedOperator);
        }
        self.space()?;
        match kind {
            Kind::Text => {
                self.rest = literal(self.rest, substring)?;
                Ok(())
            }
            Kind::Boolean => one_of(self.word()?, &["true", "false"])
                .then_some(())
                .ok_or(InvalidLiteral),
            Kind::Id => {
                let word = self.word()?;
                let id = word
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(word);
                if id.starts_with('0')
                    || !id.bytes().all(|b| b.is_ascii_digit())
                    || id.parse::<i64>().is_err()
                {
                    return Err(InvalidLiteral);
                }
                Ok(())
            }
        }
    }
}

// Only ASCII spaces delimit tokens. Outside literals every other character
// must match a closed keyword, attribute or scalar. Inside, check decoded
// Unicode scalars too, including supplementary JSON surrogate pairs.
fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

fn hex_unit(chars: &mut Chars<'_>) -> Result<u16, FilterError> {
    let (digits, rest) = chars.as_str().split_at_checked(4).ok_or(InvalidLiteral)?;
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InvalidLiteral);
    }
    *chars = rest.chars();
    u16::from_str_radix(digits, 16).map_err(|_| InvalidLiteral)
}

fn escape(chars: &mut Chars<'_>) -> Result<char, FilterError> {
    match chars.next() {
        Some(c @ ('"' | '/')) => Ok(c),
        Some('u') => {
            let first = hex_unit(chars)?;
            if !(0xd800..=0xdbff).contains(&first) {
                return char::from_u32(u32::from(first)).ok_or(InvalidLiteral);
            }
            if chars.next() != Some('\\') || chars.next() != Some('u') {
                return Err(InvalidLiteral);
            }
            let second = hex_unit(chars)?;
            char::decode_utf16([first, second])
                .next()
                .and_then(Result::ok)
                .ok_or(InvalidLiteral)
        }
        // Remaining JSON escapes represent controls or a pattern escape.
        _ => Err(InvalidLiteral),
    }
}

fn literal(input: &str, substring: bool) -> Result<&str, FilterError> {
    let mut chars = input.strip_prefix('"').ok_or(InvalidLiteral)?.chars();
    let mut bytes = 0usize;
    let mut nonblank = false;
    let mut previous = None;
    while let Some(raw) = chars.next() {
        if raw == '"' {
            return nonblank.then_some(chars.as_str()).ok_or(InvalidLiteral);
        }
        let c = if raw == '\\' {
            escape(&mut chars)?
        } else {
            raw
        };
        // No regex or glob language. Also exclude SQL pattern metacharacters
        // in substring operations. Keep literal plus addressing and phone prefixes.
        if forbidden(c)
            || matches!(
                c,
                '*' | '?' | '%' | '\\' | '[' | ']' | '{' | '}' | '^' | '$' | '|'
            )
            || (substring && c == '_')
            || (c == '+' && matches!(previous, Some('.' | ')' | '+')))
        {
            return Err(InvalidLiteral);
        }
        bytes = bytes
            .checked_add(c.len_utf8())
            .filter(|n| *n <= MAX_LITERAL_BYTES)
            .ok_or(TooLong)?;
        nonblank |= c != ' ';
        previous = Some(c);
    }
    Err(InvalidLiteral)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope<'static> = Scope {
        tenant_id: 7,
        bearer_scope: "scim:users.read",
    };

    fn check(filter: &str) -> Result<FilterStats, FilterError> {
        validate_filter(SCOPE, SCOPE, Policy::default(), filter)
    }

    #[test]
    fn authorization_precedes_policy_size_and_syntax() {
        let bad_policy = Policy {
            max_depth: 0,
            ..Policy::default()
        };
        let oversized = "(".repeat(MAX_FILTER_BYTES + 1);
        for target in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                bearer_scope: "scim:users.Read",
                ..SCOPE
            },
            Scope {
                bearer_scope: "scim:users",
                ..SCOPE
            },
            Scope {
                bearer_scope: "scim:users.read.extra",
                ..SCOPE
            },
        ] {
            assert_eq!(
                validate_filter(SCOPE, target, bad_policy, ""),
                Err(Unauthorized)
            );
            for input in ["id pr", "secret pr", &oversized] {
                assert_eq!(
                    validate_filter(SCOPE, target, Policy::default(), input),
                    Err(Unauthorized)
                );
            }
        }
        for tenant_id in [0, -1] {
            let scope = Scope { tenant_id, ..SCOPE };
            assert_eq!(
                validate_filter(scope, scope, bad_policy, ""),
                Err(Unauthorized)
            );
        }
        let long = "a".repeat(MAX_SCOPE_BYTES + 1);
        for bearer_scope in ["", "*", " read", "read write", "read\u{3164}", &long] {
            let scope = Scope {
                bearer_scope,
                ..SCOPE
            };
            assert_eq!(
                validate_filter(scope, scope, Policy::default(), "id pr"),
                Err(Unauthorized)
            );
        }
    }

    #[test]
    fn invalid_policies_are_never_clamped() {
        let defaults = Policy::default();
        for bad in [0, usize::MAX] {
            for policy in [
                Policy {
                    max_filter_bytes: bad,
                    ..defaults
                },
                Policy {
                    max_depth: bad,
                    ..defaults
                },
                Policy {
                    max_nodes: bad,
                    ..defaults
                },
                Policy {
                    max_predicates: bad,
                    ..defaults
                },
            ] {
                assert_eq!(
                    validate_filter(SCOPE, SCOPE, policy, "id pr"),
                    Err(InvalidPolicy)
                );
            }
        }
        let nested = Policy {
            max_value_path_depth: 2,
            ..defaults
        };
        assert_eq!(
            validate_filter(SCOPE, SCOPE, nested, "id pr"),
            Err(InvalidPolicy)
        );
    }

    #[test]
    fn precedence_and_parent_relative_paths() {
        let filter = r#" Active eq true OR emails[type eq "work" and value ew "@example.org"] and not (ID eq "1") "#;
        assert_eq!(
            check(filter),
            Ok(FilterStats {
                depth: 5,
                nodes: 9,
                predicates: 4,
                value_path_depth: 1,
            })
        );
        for input in [
            r#"emails[primary eq false] or phoneNumbers[TYPE ne "home" and value sw "+1"]"#,
            r#"name.familyName eq "O'Malley" AND name.givenName pr"#,
            r#"userName EQ "first_last+tag@example.org" and id ge 12"#,
            r#"displayName co "a and (\"or\") \/ \uD83D\uDE03" and not(active eq FALSE)"#,
        ] {
            assert!(check(input).is_ok());
        }
        // AND binds tighter than OR, including on its right.
        assert_eq!(
            check("id pr or id pr or id pr and id pr").map(|s| s.depth),
            Ok(3)
        );
    }

    #[test]
    fn bytes_are_measured_before_trimming_and_after_decoding() {
        let input = format!("{:width$}", "id pr", width = MAX_FILTER_BYTES);
        assert!(check(&input).is_ok());
        assert_eq!(check(&format!("{input} ")), Err(TooLong));
        let text = "é".repeat(MAX_LITERAL_BYTES / 2);
        assert!(check(&format!(r#"title eq "{text}""#)).is_ok());
        assert_eq!(check(&format!(r#"title eq "{text}\u0041""#)), Err(TooLong));
        let policy = Policy {
            max_filter_bytes: 5,
            ..Policy::default()
        };
        assert!(validate_filter(SCOPE, SCOPE, policy, "id pr").is_ok());
        assert_eq!(
            validate_filter(SCOPE, SCOPE, policy, "id pr "),
            Err(TooLong)
        );
    }

    #[test]
    fn height_includes_grouping_negation_and_flat_binary_chains() {
        let grouped = format!(
            "{}id pr{}",
            "not(".repeat(MAX_DEPTH - 1),
            ")".repeat(MAX_DEPTH - 1)
        );
        assert_eq!(check(&grouped).map(|s| s.depth), Ok(MAX_DEPTH));
        assert_eq!(check(&format!("({grouped})")), Err(TooDeep));
        assert_eq!(check(&"(".repeat(MAX_FILTER_BYTES)), Err(TooDeep));
        let flat = ["id pr"; MAX_DEPTH].join(" and ");
        assert_eq!(check(&flat).map(|s| s.depth), Ok(MAX_DEPTH));
        assert_eq!(check(&format!("{flat} and id pr")), Err(TooDeep));
        let policy = Policy {
            max_depth: 2,
            ..Policy::default()
        };
        assert_eq!(
            validate_filter(SCOPE, SCOPE, policy, "emails[(value pr)]"),
            Err(TooDeep)
        );
    }

    #[test]
    fn default_node_and_predicate_ceilings_are_inclusive() {
        // Eight conjunctions avoid hitting the separate chain height limit.
        let conjunction = ["id pr"; 8].join(" and ");
        let disjunction = [conjunction.as_str(); 8].join(" or ");
        let filter = format!("({disjunction})");
        assert_eq!(
            check(&filter),
            Ok(FilterStats {
                depth: MAX_DEPTH,
                nodes: MAX_NODES,
                predicates: MAX_PREDICATES,
                value_path_depth: 0,
            })
        );
        assert_eq!(check(&format!("({filter})")), Err(TooManyNodes));
        let fewer = Policy {
            max_predicates: MAX_PREDICATES - 1,
            ..Policy::default()
        };
        assert_eq!(
            validate_filter(SCOPE, SCOPE, fewer, &filter),
            Err(TooManyPredicates)
        );
    }

    #[test]
    fn budgets_span_all_branches_and_paths() {
        let input = "emails[value pr or type pr] and active pr";
        let exact = Policy {
            max_nodes: 6,
            max_predicates: 3,
            ..Policy::default()
        };
        assert!(validate_filter(SCOPE, SCOPE, exact, input).is_ok());
        let nodes = Policy {
            max_nodes: 5,
            ..exact
        };
        let predicates = Policy {
            max_predicates: 2,
            ..exact
        };
        assert_eq!(
            validate_filter(SCOPE, SCOPE, nodes, input),
            Err(TooManyNodes)
        );
        assert_eq!(
            validate_filter(SCOPE, SCOPE, predicates, input),
            Err(TooManyPredicates)
        );
        let disabled = Policy {
            max_value_path_depth: 0,
            ..exact
        };
        assert_eq!(
            validate_filter(SCOPE, SCOPE, disabled, input),
            Err(ValuePathDepth)
        );
        assert!(validate_filter(SCOPE, SCOPE, disabled, "emails.value pr").is_ok());
        assert_eq!(
            check("emails[not (phoneNumbers[value pr])]"),
            Err(ValuePathDepth)
        );
    }

    #[test]
    fn allowlist_cannot_be_escaped_by_path_or_branch() {
        for name in [
            "password",
            "SaLt",
            "SECRET",
            "token",
            "name.token",
            "userName.extra",
            "other",
            "urn:x:userName",
        ] {
            assert_eq!(
                check(&format!("active pr or {name} pr")),
                Err(UnknownAttribute)
            );
            assert_eq!(check(&format!("emails[{name} pr]")), Err(UnknownAttribute));
        }
        for input in [
            "emails[userName pr]",
            "value pr",
            "phoneNumbers[primary pr]",
            "name[value pr]",
        ] {
            assert_eq!(check(input), Err(UnknownAttribute));
        }
    }

    #[test]
    fn rejects_pattern_operations_and_decoded_wildcards() {
        for op in ["regex", "matches", "re", "like", "=~", "glob"] {
            assert_eq!(
                check(&format!(r#"title {op} "x""#)),
                Err(UnsupportedOperator)
            );
        }
        for pattern in [
            ".*", "*", "^a", "abc?", "(a+)+", "[ab]", "a{1,}", ".+", "%", "a_b", r"\u002a",
            r"\u0025", r"\u005f", r"\\d",
        ] {
            assert_eq!(
                check(&format!(r#"userName co "{pattern}""#)),
                Err(InvalidLiteral)
            );
        }
        assert_eq!(check(r#"userName eq "\u002a""#), Err(InvalidLiteral));
    }

    #[test]
    fn rejects_invisible_raw_and_json_escaped_scalars() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert_eq!(check(&format!(r#"title eq "a{c}b""#)), Err(InvalidLiteral));
            assert!(check(&format!("{c}id pr")).is_err());
            let mut escaped = String::new();
            for unit in c.encode_utf16(&mut [0; 2]) {
                escaped.push_str(&format!(r"\u{unit:04x}"));
            }
            assert_eq!(
                check(&format!(r#"title eq "a{escaped}b""#)),
                Err(InvalidLiteral)
            );
        }
    }

    #[test]
    fn consumes_complete_expressions_and_checks_types() {
        for input in [
            "",
            " ",
            "()",
            "not active pr",
            "id pr or",
            "id pr extra",
            "id pr and ()",
            "(id pr",
            "id pr)",
            "id prand id pr",
            "(id pr)or id pr",
            "emails[]",
            "emails[value pr)",
            "emails[value pr].value pr",
            "emails[value pr] pr",
            "active co true",
            "active gt false",
            "active eq 1",
            "id eq -1",
            "id eq 01",
            "id eq 9223372036854775808",
            "id sw 1",
            "title eq null",
            "title eq unquoted",
            r#"title eq """#,
            r#"title eq "  ""#,
            r#"title eq "x"or id pr"#,
            r#"title eq "x"#,
            r#"title eq "\n""#,
            r#"title eq "\u+123""#,
            r#"title eq "\uDC00""#,
            r#"title eq "\uD800\u0041""#,
            r#"title eq "\u123""#,
            r#"title eq "\u12界""#,
        ] {
            assert!(check(input).is_err());
        }
    }

    #[test]
    fn diagnostics_only_contain_categories_and_counts() {
        let ok = check(r#"userName eq "private-marker""#);
        assert_eq!(ok, check(r#"userName eq "other""#));
        let bad = check(r#"private-marker eq "private-marker""#);
        assert_eq!(bad, Err(UnknownAttribute));
        assert!(!format!("{ok:?} {bad:?}").contains("private-marker"));
    }
}
