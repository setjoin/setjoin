//! Parse a single SCIM filter and bind its comparison value.

pub struct Node {
    pub attribute: String,
    pub operator: String,
    pub value: String,
}

/// Go `strings.TrimSpace`: Unicode White_Space.
pub fn trim_space(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || c == '\u{85}' || c == '\u{a0}')
}

pub fn parse(filter: &str) -> Result<Node, ()> {
    let filter = trim_space(filter);
    if filter.is_empty() {
        return Err(());
    }
    // SplitN(filter, " ", 3)
    let mut parts = filter.splitn(3, ' ');
    let attr = parts.next().unwrap_or("");
    let attr = COLUMNS
        .iter()
        .find(|(name, _, _)| name.eq_ignore_ascii_case(attr))
        .map_or(attr, |&(name, _, _)| name);
    let op = parts.next().ok_or(())?.to_ascii_lowercase();
    let rest = parts.next();
    match op.as_str() {
        "eq" | "co" | "sw" => {
            let value = trim_space(rest.ok_or(())?);
            let value = if value.starts_with('"') {
                serde_json::from_str::<String>(value).map_err(|_| ())?
            } else if value.contains('"') || value.contains(char::is_whitespace) {
                return Err(());
            } else {
                value.to_owned()
            };
            if value.is_empty() || value.contains('\0') {
                return Err(());
            }
            Ok(Node {
                attribute: attr.into(),
                operator: op,
                value,
            })
        }
        "pr" if rest.is_none() => Ok(Node {
            attribute: attr.into(),
            operator: op,
            value: String::new(),
        }),
        _ => Err(()),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    Bool,
    Int,
}

const COLUMNS: &[(&str, &str, Kind)] = &[
    ("userName", "u.username", Kind::Text),
    ("externalId", "l.external_subject", Kind::Text),
    ("displayName", "u.display_name", Kind::Text),
    ("name.givenName", "u.first_name", Kind::Text),
    ("name.familyName", "u.last_name", Kind::Text),
    ("emails", "u.email", Kind::Text),
    ("emails.value", "u.email", Kind::Text),
    ("title", "u.job_title", Kind::Text),
    ("phoneNumbers.value", "u.phone", Kind::Text),
    ("active", "u.enabled", Kind::Bool),
    ("id", "u.id", Kind::Int),
];

/// Strict allowlist; unknown attributes are rejected (RFC 7644 invalidFilter).
pub fn column(attr: &str) -> Option<(&'static str, Kind)> {
    COLUMNS
        .iter()
        .find(|(name, _, _)| *name == attr)
        .map(|&(_, column, kind)| (column, kind))
}

pub enum Where {
    /// SQL fragment over `$1` (when `value` is Some) and the parameter text.
    Clause(String, Option<String>),
    /// PostgreSQL rejects the clause (ILIKE on a non-text column): Go answers 500.
    Rejected,
}

// PostgreSQL ILIKE uses backslash as its default escape. Only the SCIM
// operator contributes wildcards to the pattern.
pub(super) fn pattern(value: &str, contains: bool) -> String {
    let mut result = String::new();
    if contains {
        result.push('%');
    }
    for c in value.chars() {
        if matches!(c, '%' | '_' | '\\') {
            result.push('\\');
        }
        result.push(c);
    }
    result.push('%');
    result
}

/// Reject unsupported attributes and operators.
pub fn to_sql(node: &Node) -> Result<Where, ()> {
    let (col, kind) = column(&node.attribute).ok_or(())?;
    // The value arrives as an unknown-typed parameter in Go, so PostgreSQL parses
    // it as the column's type; the text cast reproduces that input conversion.
    let cast = match kind {
        Kind::Text => "$1",
        Kind::Bool => "$1::text::boolean",
        Kind::Int => "$1::text::bigint",
    };
    Ok(match node.operator.as_str() {
        "eq" => Where::Clause(format!("{col} = {cast}"), Some(node.value.clone())),
        "co" | "sw" if kind != Kind::Text => Where::Rejected,
        "co" | "sw" => Where::Clause(
            format!("{col} ILIKE $1"),
            Some(pattern(&node.value, node.operator == "co")),
        ),
        "pr" => Where::Clause(format!("{col} IS NOT NULL"), None),
        _ => return Err(()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scim::resolve_filter;

    #[test]
    fn filter_names_and_operators_ignore_ascii_case_but_values_do_not() {
        for (input, attribute, operator, value) in [
            (r#"EXTERNALid Eq "AbC""#, "externalId", "eq", "AbC"),
            (r#"NAME.GIVENNAME Sw "Ada""#, "name.givenName", "sw", "Ada%"),
            ("UsErNaMe CO Bob", "userName", "co", "%Bob%"),
            ("ACTIVE PR", "active", "pr", ""),
        ] {
            let node = parse(input).unwrap();
            let params = resolve_filter(&node).unwrap();
            assert_eq!(params.attribute, attribute);
            assert_eq!(params.operator, operator);
            assert_eq!(params.value, value);
            assert!(matches!(to_sql(&node), Ok(Where::Clause(_, _))));
        }
        assert!(resolve_filter(&parse("ACTIVE Co t").unwrap()).is_err());
        assert!(resolve_filter(&parse("userName.extra PR").unwrap()).is_err());
    }
}
