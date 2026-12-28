//! Mailbox Search and Recoverable Items planning for one authenticated mailbox.
//! Bind both scope IDs and the selected folder outside the expression in every
//! lookup. Bind text as literal data. Only current, readable mail rows may be
//! counted or paged. The caller owns live ACL and retention checks.
#![forbid(unsafe_code)]

pub use crate::model::MAX_QUERY_TERMS;

// ActiveSync Search limits. Charge resolved values, including repeated leaves.
pub const MAX_QUERY_BYTES: usize = 1024;
pub const MAX_QUERY_DEPTH: usize = 8;
pub const MAX_QUERY_NODES: usize = 64;
pub const MAX_RESULTS: usize = 100;
const MAX_COLLECTION_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
}

/// Classify by stored role, never by display name. Visible includes ordinary
/// Deleted Items. Hidden covers every other hidden or unresolved folder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Folder {
    Visible,
    Deletions,
    Purges,
    Hidden,
}

/// Current collection facts from a scoped lookup. Omit inaccessible collections.
#[derive(Clone, Copy)]
pub struct Collection<'a> {
    pub scope: Scope,
    pub id: &'a str,
    pub folder: Folder,
}

/// Verified authority for the supplied scope, independent of the query.
#[derive(Clone, Copy)]
pub enum Access<'a> {
    /// Supply one resolution per distinct CollectionId in the expression.
    Mailbox(&'a [Collection<'a>]),
    UserRecovery,
    AdminRecovery,
}

/// Decoded Mailbox store predicates. Borrowing the tree also bounds the
/// planner's stack use when rejecting excessively nested input.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Query<'a> {
    And(&'a [Self]),
    Or(&'a [Self]),
    Email,
    CollectionId(&'a str),
    FreeText(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    InvalidScope,
    InvalidLimit,
    FolderDenied,
    InvalidQuery,
    TooDeep,
    TooLarge,
    MissingText,
    TooManyResults,
}

#[derive(Eq, PartialEq)]
#[must_use]
pub struct Plan<'a> {
    scope: Scope,
    folder: Folder,
    query: Query<'a>,
    limit: usize,
}

impl std::fmt::Debug for Plan<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Plan([redacted])")
    }
}

/// The limit bounds the complete result set before paging. For EAS use the
/// full window even when the requested Range covers only a few rows.
pub fn plan<'a>(
    scope: Scope,
    access: Access<'_>,
    folder: Folder,
    query: Query<'a>,
    limit: usize,
) -> Result<Plan<'a>, PlanError> {
    if scope.tenant_id <= 0 || scope.mailbox_id <= 0 {
        return Err(PlanError::InvalidScope);
    }
    if !(1..=MAX_RESULTS).contains(&limit) {
        return Err(PlanError::InvalidLimit);
    }
    let collections = match (access, folder) {
        (Access::Mailbox(rows), Folder::Visible) => rows,
        (Access::UserRecovery | Access::AdminRecovery, Folder::Deletions)
        | (Access::AdminRecovery, Folder::Purges) => &[],
        _ => return Err(PlanError::FolderDenied),
    };
    validate_collections(scope, collections)?;
    let mut budget = Budget {
        nodes: MAX_QUERY_NODES,
        bytes: MAX_QUERY_BYTES,
        terms: MAX_QUERY_TERMS,
    };
    if !budget.validate(query, MAX_QUERY_DEPTH, collections)? {
        return Err(PlanError::MissingText);
    }
    Ok(Plan {
        scope,
        folder,
        query,
        limit,
    })
}

fn valid_id(id: &str) -> bool {
    (1..=MAX_COLLECTION_BYTES).contains(&id.len())
        && id != "0"
        && !id.contains(|c: char| c.is_control() || c.is_whitespace())
}

fn validate_collections(scope: Scope, mut rows: &[Collection<'_>]) -> Result<(), PlanError> {
    if rows.len() > MAX_QUERY_TERMS {
        return Err(PlanError::TooLarge);
    }
    while let Some((row, rest)) = rows.split_first() {
        if row.scope != scope
            || row.folder != Folder::Visible
            || !valid_id(row.id)
            || rest.iter().any(|other| other.id == row.id)
        {
            return Err(PlanError::FolderDenied);
        }
        rows = rest;
    }
    Ok(())
}

struct Budget {
    nodes: usize,
    bytes: usize,
    terms: usize,
}

impl Budget {
    fn charge(&mut self, value: &str) -> Result<(), PlanError> {
        self.bytes = self
            .bytes
            .checked_sub(value.len())
            .ok_or(PlanError::TooLarge)?;
        if value.trim().is_empty()
            || value.contains(char::is_control)
            || value.contains([
                '*', '?', '%', '_', '\\', '[', ']', '(', ')', '{', '}', '^', '$', '|', '+',
                '\u{2028}', '\u{2029}',
            ])
        {
            return Err(PlanError::InvalidQuery);
        }
        for term in value.split_whitespace() {
            self.terms = self.terms.checked_sub(1).ok_or(PlanError::TooLarge)?;
            if term.trim_matches('.').is_empty() {
                return Err(PlanError::InvalidQuery);
            }
        }
        Ok(())
    }

    /// True if every matching path requires literal text. Validate every
    /// sibling even when the boolean result is already known.
    fn validate(
        &mut self,
        query: Query<'_>,
        depth: usize,
        collections: &[Collection<'_>],
    ) -> Result<bool, PlanError> {
        let remaining = depth.checked_sub(1).ok_or(PlanError::TooDeep)?;
        self.nodes = self.nodes.checked_sub(1).ok_or(PlanError::TooLarge)?;
        match query {
            Query::And(children) | Query::Or(children) => {
                if children.is_empty() {
                    return Err(PlanError::InvalidQuery);
                }
                if children.len() > self.nodes {
                    return Err(PlanError::TooLarge);
                }
                let union = matches!(query, Query::Or(_));
                let mut bounded = union;
                for &child in children {
                    let has_text = self.validate(child, remaining, collections)?;
                    bounded = if union {
                        bounded && has_text
                    } else {
                        bounded || has_text
                    };
                }
                Ok(bounded)
            }
            Query::Email => {
                self.charge("Email")?;
                Ok(false)
            }
            Query::CollectionId(id) => {
                self.charge(id)?;
                if !collections.iter().any(|row| row.id == id) {
                    return Err(PlanError::FolderDenied);
                }
                Ok(false)
            }
            Query::FreeText(text) => {
                self.charge(text)?;
                if !text.chars().any(char::is_alphanumeric) {
                    return Err(PlanError::InvalidQuery);
                }
                Ok(true)
            }
        }
    }
}

impl<'a> Plan<'a> {
    pub fn scope(&self) -> Scope {
        self.scope
    }

    pub fn folder(&self) -> Folder {
        self.folder
    }

    pub fn query(&self) -> Query<'a> {
        self.query
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Fetch one extra authorized match and reject overflow before reporting Total.
    pub fn probe_limit(&self) -> usize {
        self.limit + 1
    }

    /// Check the complete authorized count, including any overflow probe.
    pub fn check_total(&self, count: usize) -> Result<(), PlanError> {
        if count > self.limit {
            return Err(PlanError::TooManyResults);
        }
        Ok(())
    }

    /// Recheck the current readable mail collection before testing text.
    /// Missing match evidence denies the row even in an OR branch.
    pub fn matches(&self, row: Collection<'_>, mut test: impl FnMut(&str) -> Option<bool>) -> bool {
        row.scope == self.scope
            && row.folder == self.folder
            && valid_id(row.id)
            && evaluate(self.query, row.id, &mut test) == Some(true)
    }
}

fn evaluate(
    query: Query<'_>,
    id: &str,
    test: &mut impl FnMut(&str) -> Option<bool>,
) -> Option<bool> {
    match query {
        Query::And(children) | Query::Or(children) => {
            let union = matches!(query, Query::Or(_));
            let mut matched = !union;
            for &child in children {
                let hit = evaluate(child, id, test)?;
                matched = if union {
                    matched || hit
                } else {
                    matched && hit
                };
            }
            Some(matched)
        }
        Query::Email => Some(true),
        Query::CollectionId(expected) => Some(expected == id),
        Query::FreeText(value) => test(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Query::{And, CollectionId, Email, FreeText, Or};

    const SCOPE: Scope = Scope {
        tenant_id: 17,
        mailbox_id: 42,
    };
    const INBOX: Collection<'static> = Collection {
        scope: SCOPE,
        id: "inbox",
        folder: Folder::Visible,
    };
    const MAIL: Access<'static> = Access::Mailbox(&[INBOX]);
    const TEXT: Query<'static> = FreeText("invoice");
    const FILTERED: Query<'static> = And(&[TEXT, CollectionId("inbox")]);

    fn mailbox(query: Query<'_>) -> Result<Plan<'_>, PlanError> {
        plan(SCOPE, MAIL, Folder::Visible, query, MAX_RESULTS)
    }

    #[test]
    fn nested_search_preserves_literals_order_and_scope() {
        let query = And(&[
            Email,
            CollectionId("inbox"),
            Or(&[TEXT, FreeText("Q2 report")]),
        ]);
        let first = mailbox(query).expect("valid mailbox query");
        assert_eq!(first, mailbox(query).expect("repeat"));
        assert_eq!(first.scope(), SCOPE);
        assert_eq!(first.folder(), Folder::Visible);
        assert!(first.query() == query);
        assert_eq!(format!("{first:?}"), "Plan([redacted])");
        let mut calls = Vec::new();
        assert!(first.matches(INBOX, |value| {
            calls.push(value.to_owned());
            Some(value == "Q2 report")
        }));
        assert_eq!(calls, ["invoice", "Q2 report"]);
        assert!(!first.matches(INBOX, |_| Some(false)));
        assert!(!first.matches(INBOX, |value| (value == "invoice").then_some(true)));
        assert!(!first.matches(
            Collection {
                id: "Inbox",
                ..INBOX
            },
            |_| Some(true)
        ));
    }

    #[test]
    fn invalid_or_foreign_scope_never_reaches_text() {
        let search = mailbox(TEXT).expect("all visible folders");
        for id in [i64::MIN, -1, 0, 99] {
            for scope in [
                Scope {
                    tenant_id: id,
                    ..SCOPE
                },
                Scope {
                    mailbox_id: id,
                    ..SCOPE
                },
            ] {
                if id <= 0 {
                    assert_eq!(
                        plan(scope, MAIL, Folder::Visible, TEXT, 1),
                        Err(PlanError::InvalidScope)
                    );
                }
                let row = Collection { scope, ..INBOX };
                assert_eq!(
                    plan(SCOPE, Access::Mailbox(&[row]), Folder::Visible, FILTERED, 1),
                    Err(PlanError::FolderDenied)
                );
                let mut called = false;
                assert!(!search.matches(row, |_| {
                    called = true;
                    Some(true)
                }));
                assert!(!called);
            }
        }
    }

    #[test]
    fn recovery_requires_the_exact_grant_and_folder() {
        use Access::{AdminRecovery, UserRecovery};
        use Folder::{Deletions, Hidden, Purges, Visible};
        for access in [MAIL, UserRecovery, AdminRecovery] {
            for folder in [Visible, Deletions, Purges, Hidden] {
                let result = plan(SCOPE, access, folder, TEXT, 1);
                let allowed = match access {
                    Access::Mailbox(_) => folder == Visible,
                    UserRecovery => folder == Deletions,
                    AdminRecovery => matches!(folder, Deletions | Purges),
                };
                if !allowed {
                    assert_eq!(result, Err(PlanError::FolderDenied));
                    continue;
                }
                let search = result.expect("authorized folder");
                assert_eq!(search.folder(), folder);
                for actual in [Visible, Deletions, Purges, Hidden] {
                    let row = Collection {
                        folder: actual,
                        ..INBOX
                    };
                    assert_eq!(search.matches(row, |_| Some(true)), actual == folder);
                }
            }
        }
        assert_eq!(
            plan(SCOPE, AdminRecovery, Purges, FILTERED, 1),
            Err(PlanError::FolderDenied)
        );
    }

    #[test]
    fn missing_ambiguous_or_hidden_collection_rejects_the_entire_tree() {
        let query = Or(&[TEXT, FILTERED]);
        let check = |rows: &[Collection<'_>]| {
            assert_eq!(
                plan(SCOPE, Access::Mailbox(rows), Folder::Visible, query, 1),
                Err(PlanError::FolderDenied)
            );
        };
        check(&[]);
        check(&[INBOX, INBOX]);
        check(&[
            INBOX,
            Collection {
                id: "other",
                folder: Folder::Hidden,
                ..INBOX
            },
        ]);
        assert_eq!(
            plan(
                SCOPE,
                Access::Mailbox(&[INBOX; MAX_QUERY_TERMS + 1]),
                Folder::Visible,
                query,
                1
            ),
            Err(PlanError::TooLarge)
        );
        for folder in [Folder::Deletions, Folder::Purges, Folder::Hidden] {
            let row = Collection { folder, ..INBOX };
            check(&[row]);
            check(&[INBOX, row]);
            check(&[row, INBOX]);
        }
    }

    #[test]
    fn collection_ids_are_bounded_and_cannot_be_empty_or_root() {
        let max = "a".repeat(MAX_COLLECTION_BYTES);
        let over = format!("{max}a");
        for id in ["", "0", "a b", "a\nb", &over, &max] {
            let row = Collection { id, ..INBOX };
            let children = [TEXT, CollectionId(id)];
            let result = plan(
                SCOPE,
                Access::Mailbox(&[row]),
                Folder::Visible,
                And(&children),
                1,
            );
            assert_eq!(result.is_ok(), id == max);
            assert_eq!(
                mailbox(TEXT).expect("valid").matches(row, |_| Some(true)),
                id == max
            );
        }
    }

    #[test]
    fn every_alternative_needs_text_and_all_leaves_are_checked() {
        for query in [
            Email,
            CollectionId("inbox"),
            Or(&[TEXT, Email]),
            Or(&[FILTERED, Email]),
        ] {
            assert_eq!(mailbox(query), Err(PlanError::MissingText));
        }
        assert!(mailbox(And(&[TEXT, Or(&[Email, CollectionId("inbox")])])).is_ok());
        for query in [And(&[]), Or(&[]), And(&[TEXT, Or(&[])])] {
            assert_eq!(mailbox(query), Err(PlanError::InvalidQuery));
        }
        for value in [
            "",
            "  ",
            "\u{200b}",
            "...",
            "word .",
            "a\nb",
            "a\0b",
            "a\u{2028}b",
            "*all",
            "r?port",
            "a%b",
            "a_b",
            "[a]",
            "(a|b)",
            "a\\b",
        ] {
            assert_eq!(
                mailbox(And(&[TEXT, FreeText(value)])),
                Err(PlanError::InvalidQuery)
            );
        }
    }

    #[test]
    fn bytes_and_terms_are_charged_across_repeated_branches() {
        let half = "é".repeat(MAX_QUERY_BYTES / 2 / "é".len());
        let repeated = [FreeText(&half); 2];
        assert!(mailbox(Or(&repeated)).is_ok());
        assert_eq!(
            mailbox(And(&[Or(&repeated), FreeText("a")])),
            Err(PlanError::TooLarge)
        );
        let words = "word ".repeat(MAX_QUERY_TERMS - 2);
        let children = [Email, CollectionId("inbox"), FreeText(&words)];
        assert!(mailbox(And(&children)).is_ok());
        assert_eq!(
            mailbox(Or(&[And(&children), TEXT])),
            Err(PlanError::TooLarge)
        );
    }

    #[test]
    fn depth_includes_the_leaf_and_nodes_include_all_groups() {
        fn nested(query: Query<'_>, levels: usize) -> Result<(), PlanError> {
            if levels == 1 {
                return mailbox(query).map(|_| ());
            }
            nested(And(std::slice::from_ref(&query)), levels - 1)
        }
        assert_eq!(nested(TEXT, MAX_QUERY_DEPTH), Ok(()));
        assert_eq!(nested(TEXT, MAX_QUERY_DEPTH + 1), Err(PlanError::TooDeep));

        // One root, 31 groups and 32 leaves. One extra group exceeds 64.
        let mut children = [Or(&[TEXT]); 32];
        children[0] = TEXT;
        assert!(mailbox(And(&children)).is_ok());
        children[0] = Or(&[TEXT]);
        assert_eq!(mailbox(And(&children)), Err(PlanError::TooLarge));
        assert_eq!(
            mailbox(Or(&[TEXT; MAX_QUERY_NODES])),
            Err(PlanError::TooLarge)
        );
    }

    #[test]
    fn limits_reject_overflow_instead_of_returning_partial_totals() {
        for limit in [0, MAX_RESULTS + 1, usize::MAX] {
            assert_eq!(
                plan(SCOPE, MAIL, Folder::Visible, TEXT, limit),
                Err(PlanError::InvalidLimit)
            );
        }
        for limit in [1, MAX_RESULTS] {
            let search = plan(SCOPE, MAIL, Folder::Visible, TEXT, limit).expect("inclusive limit");
            assert_eq!(search.limit(), limit);
            assert_eq!(search.probe_limit(), limit + 1);
            assert_eq!(search.check_total(0), Ok(()));
            assert_eq!(search.check_total(limit), Ok(()));
            assert_eq!(
                search.check_total(search.probe_limit()),
                Err(PlanError::TooManyResults)
            );
            assert_eq!(
                search.check_total(usize::MAX),
                Err(PlanError::TooManyResults)
            );
        }
    }
}
