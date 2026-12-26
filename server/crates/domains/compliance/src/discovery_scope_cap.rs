//! Admission for one eDiscovery search start. Resolve mailbox ownership from
//! current server state independently of the request. Repeat admission at job
//! execution and bind tenant, mailbox IDs and time as mandatory predicates
//! outside the entire expression, including for counts and subsequent pages.
//! This plan grants no access to read or export results.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::ActorId;

// Match the Exchange search facade and its KQL and scope budgets.
pub const MAX_MAILBOXES: usize = 256;
pub const MAX_DEPTH: usize = 8;
pub const MAX_TERMS: usize = 64;
pub const MAX_QUERY_BYTES: usize = 4096;
pub const MAX_PREFIXES: usize = 4;
pub const MIN_PREFIX_CHARS: usize = 3;
pub const MAX_WINDOW_SECONDS: i64 = 90 * 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Authoritative mailbox binding. A missing or ambiguous lookup must fail.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Location {
    pub tenant_id: i64,
    pub mailbox_id: i64,
}

/// Borrowed tree so even rejecting an excessively deep input needs no recursive
/// allocation or drop. A term is one alphanumeric word with optional final '*'.
/// Bind its value as data. Never reinterpret a leaf as a query string.
#[derive(Clone, Copy)]
pub enum Expr<'a> {
    Term(&'a str),
    Not(&'a Expr<'a>),
    And(&'a [Expr<'a>]),
    Or(&'a [Expr<'a>]),
}

/// Required UTC interval [start_unix_seconds, end_unix_seconds).
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub mailbox_ids: &'a [i64],
    pub start_unix_seconds: i64,
    pub end_unix_seconds: i64,
    pub query: Expr<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidMailboxCount,
    InvalidMailbox,
    InvalidWindow,
    TooDeep,
    TooManyTerms,
    TooMuchText,
    InvalidExpression,
    InvalidWildcard,
}

#[must_use]
pub struct Plan<'a> {
    tenant_id: i64,
    request: Request<'a>,
}

impl<'a> Plan<'a> {
    pub fn tenant_id(&self) -> i64 {
        self.tenant_id
    }

    pub fn request(&self) -> &Request<'a> {
        &self.request
    }

    /// Repeat the scope check on live row facts before exposing a hit.
    pub fn covers(&self, location: Location, received_unix_seconds: i64) -> bool {
        self.tenant_id == location.tenant_id
            && self.request.mailbox_ids.contains(&location.mailbox_id)
            && (self.request.start_unix_seconds..self.request.end_unix_seconds)
                .contains(&received_unix_seconds)
    }
}

fn require_direct_user(
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Error> {
    if guest || impersonator.is_some() || agent_grant_id.is_some() {
        return Err(Error::Forbidden);
    }
    Ok(())
}

/// Use principals minted for the same authenticated request. A global search
/// grant still limits this operation to the verified user's own domain.
pub fn admit<'a>(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    resolved: &[Location],
    request: Request<'a>,
) -> Result<Plan<'a>, Error> {
    require_direct_user(user.is_guest(), user.impersonator(), user.agent_grant_id())?;
    if admin.actor() != user.user() || admin.generation() != user.generation() {
        return Err(Error::Forbidden);
    }
    admit_for(
        user.domain_id(),
        |required| admin.require_global_permission(required).is_ok(),
        resolved,
        request,
    )
}

fn admit_for<'a>(
    tenant_id: Option<i64>,
    has_global: impl FnOnce(&[&str]) -> bool,
    resolved: &[Location],
    request: Request<'a>,
) -> Result<Plan<'a>, Error> {
    let tenant_id = tenant_id.filter(|id| *id > 0).ok_or(Error::Forbidden)?;
    if !has_global(&["compliance.write"]) {
        return Err(Error::Forbidden);
    }
    let ids = request.mailbox_ids;
    if ids.is_empty() || ids.len() > MAX_MAILBOXES {
        return Err(Error::InvalidMailboxCount);
    }
    let mut remaining = ids;
    while let Some((&mailbox_id, rest)) = remaining.split_first() {
        if mailbox_id <= 0 || rest.contains(&mailbox_id) {
            return Err(Error::InvalidMailbox);
        }
        remaining = rest;
    }
    // Equal lengths plus a match for every distinct requested ID prove an
    // exact bijection, regardless of lookup order. Never admit a partial set.
    if resolved.len() != ids.len() {
        return Err(Error::Forbidden);
    }
    for &mailbox_id in ids {
        if !resolved.contains(&Location {
            tenant_id,
            mailbox_id,
        }) {
            return Err(Error::Forbidden);
        }
    }
    let width = request
        .end_unix_seconds
        .checked_sub(request.start_unix_seconds)
        .ok_or(Error::InvalidWindow)?;
    if request.start_unix_seconds < 0
        || request.end_unix_seconds > MAX_UNIX_SECONDS
        || !(1..=MAX_WINDOW_SECONDS).contains(&width)
    {
        return Err(Error::InvalidWindow);
    }
    let mut budget = Budget {
        terms: MAX_TERMS,
        bytes: MAX_QUERY_BYTES,
        prefixes: MAX_PREFIXES,
    };
    budget.check(request.query, MAX_DEPTH)?;
    Ok(Plan { tenant_id, request })
}

// Depth is per path. Every occurrence spends the same request-wide budgets,
// including repeated subtrees and terms underneath NOT.
struct Budget {
    terms: usize,
    bytes: usize,
    prefixes: usize,
}

impl Budget {
    fn check(&mut self, expr: Expr<'_>, depth: usize) -> Result<(), Error> {
        let descend = || depth.checked_sub(1).ok_or(Error::TooDeep);
        match expr {
            Expr::Term(text) => self.term(text),
            Expr::Not(child) => self.check(*child, descend()?),
            Expr::And(children) | Expr::Or(children) => {
                let remaining = descend()?;
                if children.len() < 2 {
                    return Err(Error::InvalidExpression);
                }
                if children.len() > self.terms {
                    return Err(Error::TooManyTerms);
                }
                for child in children {
                    self.check(*child, remaining)?;
                }
                Ok(())
            }
        }
    }

    fn term(&mut self, text: &str) -> Result<(), Error> {
        self.terms = self.terms.checked_sub(1).ok_or(Error::TooManyTerms)?;
        self.bytes = self
            .bytes
            .checked_sub(text.len())
            .ok_or(Error::TooMuchText)?;
        if let Some(prefix) = text.strip_suffix('*') {
            if !prefix.chars().all(char::is_alphanumeric)
                || prefix.chars().count() < MIN_PREFIX_CHARS
            {
                return Err(Error::InvalidWildcard);
            }
            self.prefixes = self.prefixes.checked_sub(1).ok_or(Error::InvalidWildcard)?;
        } else if text.contains(['*', '?']) {
            return Err(Error::InvalidWildcard);
        } else if text.is_empty() || !text.chars().all(char::is_alphanumeric) {
            return Err(Error::InvalidExpression);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: Location = Location {
        tenant_id: 7,
        mailbox_id: i64::MAX,
    };
    const SECOND: Location = Location {
        tenant_id: 7,
        mailbox_id: 12,
    };
    const FOREIGN: Location = Location {
        tenant_id: 8,
        ..FIRST
    };
    const REQUEST: Request<'static> = Request {
        mailbox_ids: &[i64::MAX, 12],
        start_unix_seconds: 1,
        end_unix_seconds: 1 + MAX_WINDOW_SECONDS,
        query: Expr::Term("report"),
    };

    fn writer(required: &[&str]) -> bool {
        required == ["compliance.write"]
    }

    fn start(request: Request<'_>) -> Result<Plan<'_>, Error> {
        admit_for(Some(7), writer, &[SECOND, FIRST], request)
    }

    fn check(query: Expr<'_>) -> Result<(), Error> {
        start(Request { query, ..REQUEST }).map(|_| ())
    }

    #[test]
    fn only_direct_users_can_start_searches() {
        let actor = ActorId::new(7).unwrap();
        assert_eq!(require_direct_user(false, None, None), Ok(()));
        for (guest, impersonator, grant) in [
            (true, None, None),
            (false, Some(actor), None),
            (false, None, Some("grant")),
            (false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonator, grant),
                Err(Error::Forbidden)
            );
        }
    }

    #[test]
    fn requires_global_search_start_permission_before_request_validation() {
        let malformed = Request {
            mailbox_ids: &[],
            ..REQUEST
        };
        for grant in ["mail.export", "compliance.read", "chat.ediscovery", ""] {
            assert_eq!(
                admit_for(
                    Some(7),
                    |required| required.contains(&grant),
                    &[],
                    malformed
                )
                .err(),
                Some(Error::Forbidden)
            );
        }
        for tenant in [None, Some(0), Some(-1), Some(8)] {
            assert_eq!(
                admit_for(tenant, writer, &[FIRST, SECOND], REQUEST).err(),
                Some(Error::Forbidden)
            );
        }
    }

    #[test]
    fn rejects_partial_ambiguous_or_foreign_resolution() {
        for resolved in [
            &[FIRST][..],
            &[FIRST, FIRST],
            &[SECOND, FOREIGN],
            &[FIRST, SECOND, FOREIGN],
        ] {
            assert_eq!(
                admit_for(Some(7), writer, resolved, REQUEST).err(),
                Some(Error::Forbidden)
            );
        }
    }

    #[test]
    fn invalid_ids_take_precedence_over_missing_or_mismatched_resolution() {
        for mailbox_ids in [&[0, 12], &[-1, 12], &[12, 12], &[99, 0]] {
            let request = Request {
                mailbox_ids,
                ..REQUEST
            };
            for resolved in [&[][..], &[SECOND], &[SECOND, FIRST]] {
                assert_eq!(
                    admit_for(Some(7), writer, resolved, request).err(),
                    Some(Error::InvalidMailbox)
                );
            }
        }
    }

    #[test]
    fn bounds_locations_before_looking_up_individual_ids() {
        for mailbox_ids in [&[][..], &[12; MAX_MAILBOXES + 1]] {
            assert_eq!(
                start(Request {
                    mailbox_ids,
                    ..REQUEST
                })
                .err(),
                Some(Error::InvalidMailboxCount)
            );
        }
        let ids: Vec<_> = (1_i64..).take(MAX_MAILBOXES).collect();
        let resolved: Vec<_> = ids
            .iter()
            .map(|&mailbox_id| Location {
                tenant_id: 7,
                mailbox_id,
            })
            .collect();
        let request = Request {
            mailbox_ids: &ids,
            ..REQUEST
        };
        assert!(admit_for(Some(7), writer, &resolved, request).is_ok());
    }

    #[test]
    fn boolean_operators_cannot_widen_mailbox_or_time_scope() -> Result<(), Error> {
        let plan = start(Request {
            query: Expr::Or(&[Expr::Not(&Expr::Term("draft")), Expr::Term("abc*")]),
            ..REQUEST
        })?;
        assert_eq!(plan.tenant_id(), 7);
        assert_eq!(plan.request().mailbox_ids, REQUEST.mailbox_ids);
        assert!(plan.covers(FIRST, 1));
        assert!(plan.covers(SECOND, MAX_WINDOW_SECONDS));
        assert!(!plan.covers(FOREIGN, 1));
        assert!(!plan.covers(
            Location {
                mailbox_id: 13,
                ..FIRST
            },
            1
        ));
        assert!(!plan.covers(FIRST, 0));
        assert!(!plan.covers(FIRST, REQUEST.end_unix_seconds));
        Ok(())
    }

    #[test]
    fn rejects_empty_reversed_excessive_and_overflowing_windows() {
        for (start_unix_seconds, end_unix_seconds) in [
            (0, 0),
            (-1, 1),
            (2, 1),
            (0, MAX_WINDOW_SECONDS + 1),
            (MAX_UNIX_SECONDS, MAX_UNIX_SECONDS + 1),
            (i64::MIN, i64::MAX),
            (i64::MAX, i64::MIN),
        ] {
            assert_eq!(
                start(Request {
                    start_unix_seconds,
                    end_unix_seconds,
                    ..REQUEST
                })
                .err(),
                Some(Error::InvalidWindow)
            );
        }
        assert!(start(Request {
            start_unix_seconds: MAX_UNIX_SECONDS - 1,
            end_unix_seconds: MAX_UNIX_SECONDS,
            ..REQUEST
        })
        .is_ok());
    }

    #[test]
    fn counts_every_operator_on_the_path() {
        fn nested(levels: usize, expr: Expr<'_>) -> Result<(), Error> {
            if levels == 0 {
                return check(expr);
            }
            nested(levels - 1, Expr::Not(&expr))
        }
        let leaf = Expr::Term("a");
        assert_eq!(nested(MAX_DEPTH, leaf), Ok(()));
        assert_eq!(
            nested(MAX_DEPTH, Expr::Or(&[leaf, leaf])),
            Err(Error::TooDeep)
        );
        assert_eq!(nested(MAX_DEPTH + 1, leaf), Err(Error::TooDeep));
    }

    #[test]
    fn shares_term_and_byte_budgets_across_branches() {
        let terms = [Expr::Term("a"); MAX_TERMS / 2];
        let group = Expr::And(&terms);
        assert_eq!(check(Expr::Or(&[group, group])), Ok(()));
        assert_eq!(
            check(Expr::Or(&[group, group, Expr::Not(&group)])),
            Err(Error::TooManyTerms)
        );
        assert_eq!(
            check(Expr::And(&[Expr::Term("a"); MAX_TERMS + 1])),
            Err(Error::TooManyTerms)
        );
        let full = "é".repeat(MAX_QUERY_BYTES / 2);
        assert_eq!(check(Expr::Term(&full)), Ok(()));
        assert_eq!(
            check(Expr::And(&[Expr::Term(&full), Expr::Term("b")])),
            Err(Error::TooMuchText)
        );
    }

    #[test]
    fn rejects_empty_groups_and_non_atomic_terms() {
        for expr in [Expr::And(&[]), Expr::Or(&[Expr::Term("x")])] {
            assert_eq!(check(expr), Err(Error::InvalidExpression));
        }
        for text in ["", " ", "a b", "a\0b", "mailbox:12", "abc%", "a_b"] {
            assert_eq!(check(Expr::Term(text)), Err(Error::InvalidExpression));
        }
    }

    #[test]
    fn limits_trailing_wildcards_by_characters_and_total_occurrences() {
        for text in ["*", "ab*", "猫猫*", "*abc", "ab*c", "abc**", "abc?", "a.b*"] {
            assert_eq!(
                check(Expr::Not(&Expr::Term(text))),
                Err(Error::InvalidWildcard)
            );
        }
        let prefixes = [Expr::Term("猫猫猫*"); MAX_PREFIXES];
        let group = Expr::And(&prefixes);
        assert_eq!(check(group), Ok(()));
        assert_eq!(
            check(Expr::Or(&[group, Expr::Term("abc*")])),
            Err(Error::InvalidWildcard)
        );
    }
}
