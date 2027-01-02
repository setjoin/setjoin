//! In-memory Exchange dynamic distribution group expansion over authorized
//! directory rows. Obtain the viewer's scope from the bound identity and the
//! group and recipient metadata from the directory. Overrides grant no access.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

/// A caller can lower the SMTP submission recipient ceiling.
pub const MAX_MEMBERS: usize = 1_000;
pub const MAX_PREDICATES: usize = 64;
pub const MAX_ASSERTION_BYTES: usize = 1_024;

/// Both identifiers are opaque and case-sensitive. A missing address book
/// policy segment never represents an unrestricted address book.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope<'a> {
    pub tenant_id: &'a str,
    pub abp_segment: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Attribute {
    Ou,
    Department,
    Company,
    Title,
    /// Exchange CustomAttribute1 through CustomAttribute15, numbered from one.
    Custom(u8),
}

/// Compare Unicode lowercase characters without trimming. Punctuation and
/// wildcard characters are literal. Blank or control-bearing text is invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Predicate<'a> {
    Exact(Attribute, &'a str),
    Prefix(Attribute, &'a str),
}

pub struct DynamicGroup<'a> {
    pub id: &'a str,
    pub scope: Scope<'a>,
    /// All predicates must match. An empty list selects only explicit includes.
    pub predicates: &'a [Predicate<'a>],
    pub include: BTreeSet<&'a str>,
    pub exclude: BTreeSet<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecipientKind {
    Individual,
    /// Static and dynamic groups are both ineligible for nesting.
    Group,
}

/// Use canonical object IDs shared with the group and its override sets.
/// Missing values are empty strings. Custom attributes are in slot order,
/// starting with CustomAttribute1, and trailing missing slots may be omitted.
#[derive(Clone, Copy)]
pub struct Recipient<'a> {
    pub id: &'a str,
    pub scope: Scope<'a>,
    pub hidden: bool,
    pub kind: RecipientKind,
    pub ou: &'a str,
    pub department: &'a str,
    pub company: &'a str,
    pub title: &'a str,
    pub custom_attributes: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpansionError {
    InvalidScope,
    InvalidGroupId,
    InvalidFilter,
    NestedGroup,
    MemberLimitExceeded,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.trim() == id && !id.contains('*') && !id.contains(char::is_control)
}

impl Predicate<'_> {
    fn valid(self) -> bool {
        let (field, text) = match self {
            Self::Exact(field, text) | Self::Prefix(field, text) => (field, text),
        };
        !matches!(field, Attribute::Custom(n) if !(1..=15).contains(&n))
            && text.len() <= MAX_ASSERTION_BYTES
            && !text.trim().is_empty()
            && !text.contains(char::is_control)
    }

    fn matches(self, recipient: &Recipient<'_>) -> bool {
        let (field, text, prefix) = match self {
            Self::Exact(field, text) => (field, text, false),
            Self::Prefix(field, text) => (field, text, true),
        };
        let value = match field {
            Attribute::Ou => recipient.ou,
            Attribute::Department => recipient.department,
            Attribute::Company => recipient.company,
            Attribute::Title => recipient.title,
            Attribute::Custom(slot) => {
                let Some(&value) = usize::from(slot)
                    .checked_sub(1)
                    .and_then(|index| recipient.custom_attributes.get(index))
                else {
                    return false;
                };
                value
            }
        };
        // Lowercase lazily so a short prefix never copies the directory value.
        let mut actual = value.chars().flat_map(char::to_lowercase);
        for expected in text.chars().flat_map(char::to_lowercase) {
            if actual.next() != Some(expected) {
                return false;
            }
        }
        if prefix {
            !actual.any(char::is_control)
        } else {
            actual.next().is_none()
        }
    }
}

/// Return distinct visible member IDs in byte order. Exclusion wins over
/// inclusion, and inclusion bypasses only the attribute predicates. Unknown
/// IDs cannot add members. Reject selected groups without following any edges.
/// Exceeding the smaller of `limit` and [MAX_MEMBERS] fails the entire expansion.
pub fn expand<'a>(
    viewer: Scope<'_>,
    group: &DynamicGroup<'_>,
    recipients: &[Recipient<'a>],
    limit: usize,
) -> Result<Vec<&'a str>, ExpansionError> {
    if !valid_id(viewer.tenant_id)
        || !viewer.abp_segment.is_some_and(valid_id)
        || group.scope != viewer
    {
        return Err(ExpansionError::InvalidScope);
    }
    if !valid_id(group.id) {
        return Err(ExpansionError::InvalidGroupId);
    }
    if group.predicates.len() > MAX_PREDICATES || !group.predicates.iter().all(|p| p.valid()) {
        return Err(ExpansionError::InvalidFilter);
    }
    if group.include.contains(group.id) && !group.exclude.contains(group.id) {
        return Err(ExpansionError::NestedGroup);
    }

    let limit = limit.min(MAX_MEMBERS);
    let mut members = BTreeSet::new();
    for row in recipients {
        if row.scope != viewer || row.hidden || !valid_id(row.id) {
            continue;
        }
        if group.exclude.contains(row.id) {
            continue;
        }
        if !group.include.contains(row.id)
            && (group.predicates.is_empty() || !group.predicates.iter().all(|p| p.matches(row)))
        {
            continue;
        }
        if row.id == group.id || row.kind == RecipientKind::Group {
            return Err(ExpansionError::NestedGroup);
        }
        if members.len() == limit && !members.contains(row.id) {
            return Err(ExpansionError::MemberLimitExceeded);
        }
        members.insert(row.id);
    }
    Ok(members.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Attribute::*;
    use Predicate::*;

    const VIEWER: Scope<'static> = Scope {
        tenant_id: "tenant",
        abp_segment: Some("east"),
    };

    fn group<'a>(predicates: &'a [Predicate<'a>]) -> DynamicGroup<'a> {
        DynamicGroup {
            id: "team",
            scope: VIEWER,
            predicates,
            include: BTreeSet::new(),
            exclude: BTreeSet::new(),
        }
    }

    fn person(id: &str) -> Recipient<'_> {
        Recipient {
            id,
            scope: VIEWER,
            hidden: false,
            kind: RecipientKind::Individual,
            ou: "Berlin/Sales",
            department: "Süd",
            company: "Example",
            title: "Lead Engineer",
            custom_attributes: &["A.*[1]", "Blue"],
        }
    }

    #[test]
    fn group_scope_is_checked_before_filter_validation() {
        let mut dl = group(&[Prefix(Title, "")]);
        for scope in [
            Scope {
                tenant_id: "Tenant",
                ..VIEWER
            },
            Scope {
                abp_segment: Some("East"),
                ..VIEWER
            },
        ] {
            dl.scope = scope;
            assert_eq!(
                expand(VIEWER, &dl, &[], 1),
                Err(ExpansionError::InvalidScope)
            );
        }
    }

    #[test]
    fn matching_invalid_scopes_do_not_grant_access() {
        let mut dl = group(&[]);
        for scope in [
            Scope {
                tenant_id: "",
                ..VIEWER
            },
            Scope {
                tenant_id: "*",
                ..VIEWER
            },
            Scope {
                abp_segment: None,
                ..VIEWER
            },
            Scope {
                abp_segment: Some(""),
                ..VIEWER
            },
            Scope {
                abp_segment: Some("*"),
                ..VIEWER
            },
            Scope {
                abp_segment: Some(" east"),
                ..VIEWER
            },
        ] {
            dl.scope = scope;
            assert_eq!(
                expand(scope, &dl, &[], 1),
                Err(ExpansionError::InvalidScope)
            );
        }
    }

    #[test]
    fn malformed_object_ids_cannot_participate() {
        let mut dl = group(&[Exact(Company, "Example")]);
        let rows = [
            person(""),
            person("bad\nid"),
            person(" padded"),
            person("*"),
        ];
        dl.include.extend(rows.iter().map(|row| row.id));
        assert_eq!(expand(VIEWER, &dl, &rows, 0), Ok(vec![]));
        dl.id = "";
        assert_eq!(
            expand(VIEWER, &dl, &rows, 1),
            Err(ExpansionError::InvalidGroupId)
        );
    }

    #[test]
    fn invisible_rows_cannot_match_be_included_or_trigger_nesting_errors() {
        let mut dl = group(&[Exact(Company, "example")]);
        let mut tenant = person("tenant");
        tenant.scope.tenant_id = "Tenant";
        let mut segment = person("segment");
        segment.scope.abp_segment = Some("East");
        let mut missing = person("missing");
        missing.scope.abp_segment = None;
        let mut hidden = person("hidden");
        hidden.hidden = true;
        let mut nested = tenant;
        nested.id = "nested";
        nested.kind = RecipientKind::Group;
        let rows = [tenant, segment, missing, hidden, nested, person("ok")];
        assert_eq!(expand(VIEWER, &dl, &rows, 1), Ok(vec!["ok"]));
        dl.include.extend(rows.iter().map(|row| row.id));
        assert_eq!(expand(VIEWER, &dl, &rows, 1), Ok(vec!["ok"]));
    }

    #[test]
    fn predicates_are_conjunctive_case_insensitive_and_literal() {
        let rows = [person("a")];
        let dl = group(&[
            Prefix(Ou, "berlin/"),
            Exact(Department, "SÜD"),
            Exact(Company, "EXAMPLE"),
            Prefix(Title, "lead "),
            Exact(Custom(1), "a.*[1]"),
            Prefix(Custom(2), "bl"),
        ]);
        assert_eq!(expand(VIEWER, &dl, &rows, 1), Ok(vec!["a"]));
        for miss in [
            Exact(Ou, "Berlin"),
            Prefix(Department, "üd"),
            Prefix(Company, "Ex.*"),
            Exact(Title, "Lead"),
            Exact(Custom(2), "A.*[1]"),
            Prefix(Custom(3), "B"),
        ] {
            let predicates = [Exact(Company, "Example"), miss];
            assert_eq!(expand(VIEWER, &group(&predicates), &rows, 1), Ok(vec![]));
        }
    }

    #[test]
    fn prefix_rejects_controls_after_the_matching_text() {
        let dl = group(&[Prefix(Title, "lead")]);
        let mut invalid = person("invalid");
        for title in ["Lead\0", "Lead Engineer\n", "Lead\u{85}Engineer"] {
            invalid.title = title;
            assert_eq!(
                expand(VIEWER, &dl, &[invalid, person("valid")], 1),
                Ok(vec!["valid"])
            );
        }
    }

    #[test]
    fn custom_attribute_range_and_filter_budgets_are_enforced() {
        let mut row = person("a");
        row.custom_attributes = &["yes"; 15];
        let full = [Exact(Custom(15), "yes"); MAX_PREDICATES];
        assert_eq!(expand(VIEWER, &group(&full), &[row], 1), Ok(vec!["a"]));
        let oversized = "x".repeat(MAX_ASSERTION_BYTES + 1);
        for invalid in [
            Prefix(Title, ""),
            Exact(Department, "  "),
            Exact(Ou, "x\0y"),
            Exact(Custom(0), "yes"),
            Prefix(Custom(16), "yes"),
            Exact(Company, &oversized),
        ] {
            assert_eq!(
                expand(VIEWER, &group(&[invalid]), &[row], 1),
                Err(ExpansionError::InvalidFilter)
            );
        }
        let too_many = [Exact(Company, "Example"); MAX_PREDICATES + 1];
        assert_eq!(
            expand(VIEWER, &group(&too_many), &[], 1),
            Err(ExpansionError::InvalidFilter)
        );
    }

    #[test]
    fn overrides_require_visible_rows_and_exclusion_always_wins() {
        let mut dl = group(&[]);
        let mut extra = person("extra");
        extra.department = "Other";
        let rows = [person("both"), person("match"), extra, person("excluded")];
        assert_eq!(expand(VIEWER, &dl, &rows, 0), Ok(vec![]));
        dl.include.extend(["extra", "unknown", "both"]);
        dl.exclude.extend(["both", "excluded"]);
        assert_eq!(expand(VIEWER, &dl, &rows, 1), Ok(vec!["extra"]));
        dl.predicates = &[Exact(Department, "Süd")];
        assert_eq!(expand(VIEWER, &dl, &rows, 2), Ok(vec!["extra", "match"]));
    }

    #[test]
    fn self_and_nested_members_fail_without_traversal() {
        let mut dl = group(&[Prefix(Title, "Lead")]);
        let mut nested = person("other-group");
        nested.kind = RecipientKind::Group;
        let error = Err(ExpansionError::NestedGroup);
        assert_eq!(expand(VIEWER, &dl, &[person("team")], 1), error);
        assert_eq!(expand(VIEWER, &dl, &[person("a"), nested], 2), error);
        nested.title = "";
        assert_eq!(expand(VIEWER, &dl, &[nested], 1), Ok(vec![]));
        dl.include.insert(nested.id);
        assert_eq!(expand(VIEWER, &dl, &[nested], 1), error);
        dl.exclude.insert(nested.id);
        assert_eq!(expand(VIEWER, &dl, &[nested], 1), Ok(vec![]));
        dl.include.insert(dl.id);
        assert_eq!(expand(VIEWER, &dl, &[], 1), error);
    }

    #[test]
    fn limit_counts_distinct_ids_and_order_does_not_depend_on_input() {
        let dl = group(&[Prefix(Company, "Ex")]);
        let mut rows = [person("z"), person("a"), person("z"), person("a")];
        for _ in 0..2 {
            assert_eq!(expand(VIEWER, &dl, &rows, 2), Ok(vec!["a", "z"]));
            rows.reverse();
        }
        for limit in [0, 1] {
            assert_eq!(
                expand(VIEWER, &dl, &rows, limit),
                Err(ExpansionError::MemberLimitExceeded)
            );
        }
    }

    #[test]
    fn explicit_includes_cannot_raise_the_hard_cap() {
        let ids: Vec<_> = (0..=MAX_MEMBERS).map(|n| n.to_string()).collect();
        let rows: Vec<_> = ids.iter().map(|id| person(id)).collect();
        let mut dl = group(&[]);
        dl.include.extend(ids.iter().map(String::as_str));
        assert_eq!(
            expand(VIEWER, &dl, &rows, usize::MAX),
            Err(ExpansionError::MemberLimitExceeded)
        );
        dl.exclude.insert("0");
        assert_eq!(
            expand(VIEWER, &dl, &rows, usize::MAX).map(|v| v.len()),
            Ok(MAX_MEMBERS)
        );
    }
}
