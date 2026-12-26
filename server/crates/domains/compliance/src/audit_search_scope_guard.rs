//! Admission for one tenant audit search or export. Re-admit each operation
//! with live principals and server policy. Bind the tenant and inclusive time
//! range independently of the text filter. Check the entire result before
//! releasing any rows. No query, actor or audit payload enters the decision.
#![forbid(unsafe_code)]

pub use crate::discovery_scope_cap::{MAX_QUERY_BYTES, MAX_TERMS as MAX_QUERY_TOKENS};
pub use crate::mailbox_audit_query::{MAX_ROWS as MAX_SEARCH_ROWS, MAX_WINDOW_US};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

/// Matches the audit console CSV ceiling.
pub const MAX_EXPORT_ROWS: usize = 10_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Search,
    Export,
}

/// Trusted limits for the authenticated tenant. Every limit must be positive
/// and within its hard ceiling, including limits for the other operation.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_window_us: i64,
    pub max_search_rows: usize,
    pub max_export_rows: usize,
    pub max_query_tokens: usize,
}

/// Inclusive UTC Unix microseconds. The query is single-line literal text,
/// with each nonempty whitespace-separated word charged as one token.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub tenant_id: i64,
    pub operation: Operation,
    pub start_us: i64,
    pub end_us: i64,
    pub limit: usize,
    pub query: &'a str,
}

/// Project from trusted row metadata, never from the audit payload.
#[derive(Clone, Copy)]
pub struct RowScope {
    pub tenant_id: i64,
    pub occurred_at_us: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidPolicy,
    InvalidWindow,
    InvalidLimit,
    InvalidQuery,
    TooManyRows,
}

#[must_use]
pub struct Plan {
    tenant_id: i64,
    operation: Operation,
    start_us: i64,
    end_us: i64,
    limit: usize,
}

impl Plan {
    /// Bind as a hard limit at the source. For exports include one lookahead
    /// row so a truncated export cannot pass as a complete result.
    pub fn fetch_limit(&self) -> Result<usize, Error> {
        match self.operation {
            Operation::Search => Ok(self.limit),
            Operation::Export => self.limit.checked_add(1).ok_or(Error::InvalidLimit),
        }
    }

    /// Supply the whole page or export, including any lookahead, exactly once.
    /// A successful search check does not authorize an export.
    pub fn check_rows(self, rows: &[RowScope]) -> Result<Operation, Error> {
        if rows.len() > self.limit {
            return Err(Error::TooManyRows);
        }
        if rows.iter().any(|row| {
            row.tenant_id != self.tenant_id
                || !(self.start_us..=self.end_us).contains(&row.occurred_at_us)
        }) {
            return Err(Error::Forbidden);
        }
        Ok(self.operation)
    }
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Error> {
    if user.1 == Generation(0)
        || user != admin
        || guest
        || impersonator.is_some()
        || agent_grant.is_some()
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}

/// Call before any audit lookup. Supply the operation from the handler and
/// both principals from the same authenticated request. Global audit grants
/// still cannot cross the user's tenant boundary.
pub fn admit(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    policy: Policy,
    request: Request<'_>,
    now_us: i64,
) -> Result<Plan, Error> {
    require_direct_user(
        (user.user(), user.generation()),
        (admin.actor(), admin.generation()),
        user.is_guest(),
        user.impersonator(),
        user.agent_grant_id(),
    )?;
    admit_for(
        user.domain_id(),
        |required| admin.require_global_permission(required).is_ok(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        policy,
        request,
        now_us,
    )
}

fn admit_for(
    tenant: Option<i64>,
    has_global: impl FnOnce(&[&str]) -> bool,
    sod_classes: Option<&BTreeSet<String>>,
    policy: Policy,
    request: Request<'_>,
    now_us: i64,
) -> Result<Plan, Error> {
    let tenant_id = tenant.filter(|id| *id > 0).ok_or(Error::Forbidden)?;
    let permission = match request.operation {
        Operation::Search => "audit.read",
        Operation::Export => "audit.export",
    };
    if request.tenant_id != tenant_id
        || policy.tenant_id != tenant_id
        || !has_global(&[permission])
        || sod_classes.is_some_and(|classes| classes.len() != 1 || !classes.contains("audit"))
    {
        return Err(Error::Forbidden);
    }
    if !(1..=MAX_WINDOW_US).contains(&policy.max_window_us)
        || !(1..=MAX_SEARCH_ROWS).contains(&policy.max_search_rows)
        || !(1..=MAX_EXPORT_ROWS).contains(&policy.max_export_rows)
        || !(1..=MAX_QUERY_TOKENS).contains(&policy.max_query_tokens)
    {
        return Err(Error::InvalidPolicy);
    }
    if now_us < 0
        || request.start_us < 0
        || request.end_us > now_us
        || !request
            .end_us
            .checked_sub(request.start_us)
            .is_some_and(|width| (0..=policy.max_window_us).contains(&width))
    {
        return Err(Error::InvalidWindow);
    }
    let max_rows = match request.operation {
        Operation::Search => policy.max_search_rows,
        Operation::Export => policy.max_export_rows,
    };
    if !(1..=max_rows).contains(&request.limit) {
        return Err(Error::InvalidLimit);
    }
    if request.query.len() > MAX_QUERY_BYTES
        || request.query.chars().any(forbidden_char)
        || !(1..=policy.max_query_tokens).contains(&request.query.split_whitespace().count())
    {
        return Err(Error::InvalidQuery);
    }
    Ok(Plan {
        tenant_id,
        operation: request.operation,
        start_us: request.start_us,
        end_us: request.end_us,
        limit: request.limit,
    })
}

// Reject Cc, Cf, line separators, fillers and default-ignorable characters
// before splitting the original string, including at either edge.
fn forbidden_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061c}'
                | '\u{06dd}'
                | '\u{070f}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08e2}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_window_us: 10,
        max_search_rows: 2,
        max_export_rows: 3,
        max_query_tokens: 2,
    };
    const SEARCH: Request<'static> = Request {
        tenant_id: 7,
        operation: Operation::Search,
        start_us: 1,
        end_us: 11,
        limit: 2,
        query: "private.action 审核",
    };
    const EXPORT: Request<'static> = Request {
        operation: Operation::Export,
        limit: 3,
        ..SEARCH
    };
    const FIRST: RowScope = RowScope {
        tenant_id: 7,
        occurred_at_us: 1,
    };
    const LAST: RowScope = RowScope {
        occurred_at_us: 11,
        ..FIRST
    };

    fn plan(request: Request<'_>) -> Result<Plan, Error> {
        admit_for(Some(7), |_| true, None, POLICY, request, 11)
    }

    #[test]
    fn direct_session_requires_matching_actor_and_generation() {
        let actor = ActorId::new(11).unwrap();
        let other = ActorId::new(12).unwrap();
        let user = (actor, Generation(3));
        assert_eq!(require_direct_user(user, user, false, None, None), Ok(()));
        for (admin, guest, impersonator, grant) in [
            ((other, user.1), false, None, None),
            ((actor, Generation(4)), false, None, None),
            (user, true, None, None),
            (user, false, Some(other), None),
            (user, false, None, Some("")),
            (user, false, None, Some("delegated")),
        ] {
            assert_eq!(
                require_direct_user(user, admin, guest, impersonator, grant),
                Err(Error::Forbidden)
            );
        }
    }

    #[test]
    fn exact_global_grant_and_exclusive_audit_class_precede_validation() {
        let audit = BTreeSet::from(["audit".to_owned()]);
        for (request, permission) in [(SEARCH, "audit.read"), (EXPORT, "audit.export")] {
            let global = |required: &[&str]| required == [permission];
            for classes in [None, Some(&audit)] {
                assert!(admit_for(Some(7), global, classes, POLICY, request, 11).is_ok());
            }
            let invalid = Request {
                query: "\nprivate",
                ..request
            };
            for granted in [
                "audit.read",
                "audit.export",
                "compliance.write",
                "audit.*",
                "",
            ] {
                if granted != permission {
                    let other = |required: &[&str]| required.contains(&granted);
                    assert_eq!(
                        admit_for(Some(7), other, None, POLICY, invalid, -1).err(),
                        Some(Error::Forbidden)
                    );
                }
            }
            // A domain-only assignment yields no global permission proof.
            assert_eq!(
                admit_for(Some(7), |_| false, Some(&audit), POLICY, request, 11).err(),
                Some(Error::Forbidden)
            );
            for classes in [
                BTreeSet::new(),
                BTreeSet::from(["security".into()]),
                BTreeSet::from(["Audit".into()]),
                BTreeSet::from(["audit".into(), "security".into()]),
            ] {
                assert_eq!(
                    admit_for(Some(7), global, Some(&classes), POLICY, invalid, -1).err(),
                    Some(Error::Forbidden)
                );
            }
        }
        assert_eq!(
            require_direct_user(
                (ActorId::new(1).unwrap(), Generation(0)),
                (ActorId::new(1).unwrap(), Generation(0)),
                false,
                None,
                None,
            ),
            Err(Error::Forbidden)
        );
    }

    #[test]
    fn tenant_must_be_positive_and_match_both_request_and_policy() {
        for tenant in [None, Some(0), Some(-1), Some(8)] {
            assert_eq!(
                admit_for(tenant, |_| true, None, POLICY, SEARCH, -1).err(),
                Some(Error::Forbidden)
            );
        }
        for tenant_id in [-1, 0, 8] {
            let request = Request {
                tenant_id,
                query: "",
                ..EXPORT
            };
            let policy = Policy {
                tenant_id,
                ..POLICY
            };
            assert_eq!(plan(request).err(), Some(Error::Forbidden));
            assert_eq!(
                admit_for(Some(7), |_| true, None, policy, EXPORT, 11).err(),
                Some(Error::Forbidden)
            );
            assert_eq!(
                admit_for(Some(tenant_id), |_| true, None, policy, request, 11).err(),
                Some(if tenant_id > 0 {
                    Error::InvalidQuery
                } else {
                    Error::Forbidden
                })
            );
        }
    }

    #[test]
    fn window_is_inclusive_checked_and_never_future() {
        for (start_us, end_us, now) in [
            (0, 0, -1),
            (-1, 0, 0),
            (2, 1, 2),
            (1, 11, 10),
            (0, 11, 11),
            (i64::MIN, i64::MAX, i64::MAX),
            (i64::MAX, i64::MIN, i64::MAX),
        ] {
            let request = Request {
                start_us,
                end_us,
                ..SEARCH
            };
            assert_eq!(
                admit_for(Some(7), |_| true, None, POLICY, request, now).err(),
                Some(Error::InvalidWindow)
            );
        }
        for now in [0, i64::MAX] {
            let request = Request {
                start_us: now,
                end_us: now,
                ..SEARCH
            };
            let row = RowScope {
                occurred_at_us: now,
                ..FIRST
            };
            assert_eq!(
                admit_for(Some(7), |_| true, None, POLICY, request, now)
                    .and_then(|p| p.check_rows(&[row])),
                Ok(Operation::Search)
            );
        }
    }

    #[test]
    fn invalid_policy_is_never_clamped_even_for_small_requests() {
        let check = |policy| admit_for(Some(7), |_| true, None, policy, SEARCH, 11).err();
        for max_window_us in [-1, 0, MAX_WINDOW_US + 1, i64::MAX] {
            assert_eq!(
                check(Policy {
                    max_window_us,
                    ..POLICY
                }),
                Some(Error::InvalidPolicy)
            );
        }
        for max_search_rows in [0, MAX_SEARCH_ROWS + 1, usize::MAX] {
            assert_eq!(
                check(Policy {
                    max_search_rows,
                    ..POLICY
                }),
                Some(Error::InvalidPolicy)
            );
        }
        for max_export_rows in [0, MAX_EXPORT_ROWS + 1, usize::MAX] {
            assert_eq!(
                check(Policy {
                    max_export_rows,
                    ..POLICY
                }),
                Some(Error::InvalidPolicy)
            );
        }
        for max_query_tokens in [0, MAX_QUERY_TOKENS + 1, usize::MAX] {
            assert_eq!(
                check(Policy {
                    max_query_tokens,
                    ..POLICY
                }),
                Some(Error::InvalidPolicy)
            );
        }
        let maximum = Policy {
            tenant_id: 7,
            max_window_us: MAX_WINDOW_US,
            max_search_rows: MAX_SEARCH_ROWS,
            max_export_rows: MAX_EXPORT_ROWS,
            max_query_tokens: MAX_QUERY_TOKENS,
        };
        let query = "x ".repeat(MAX_QUERY_TOKENS);
        let request = Request {
            start_us: 0,
            end_us: MAX_WINDOW_US,
            limit: MAX_EXPORT_ROWS,
            query: &query,
            ..EXPORT
        };
        assert_eq!(
            admit_for(Some(7), |_| true, None, maximum, request, MAX_WINDOW_US)
                .and_then(|p| p.fetch_limit()),
            Ok(MAX_EXPORT_ROWS + 1)
        );
    }

    #[test]
    fn row_limits_apply_to_request_and_complete_result() -> Result<(), Error> {
        for request in [SEARCH, EXPORT] {
            for limit in [0, request.limit + 1, usize::MAX] {
                assert_eq!(
                    plan(Request { limit, ..request }).err(),
                    Some(Error::InvalidLimit)
                );
            }
            assert_eq!(plan(request)?.check_rows(&[]), Ok(request.operation));
            let smaller = Request {
                limit: 1,
                ..request
            };
            assert_eq!(
                plan(smaller)?.check_rows(&[FIRST, LAST]),
                Err(Error::TooManyRows)
            );
        }
        assert_eq!(plan(SEARCH)?.fetch_limit(), Ok(2));
        assert_eq!(plan(EXPORT)?.fetch_limit(), Ok(4));
        assert_eq!(
            plan(SEARCH)?.check_rows(&[FIRST, LAST]),
            Ok(Operation::Search)
        );
        assert_eq!(
            plan(EXPORT)?.check_rows(&[FIRST, FIRST, LAST]),
            Ok(Operation::Export)
        );
        assert_eq!(
            plan(EXPORT)?.check_rows(&[FIRST; 4]),
            Err(Error::TooManyRows)
        );
        Ok(())
    }

    #[test]
    fn foreign_or_out_of_range_tail_rejects_the_whole_batch() -> Result<(), Error> {
        for row in [
            RowScope {
                tenant_id: 8,
                ..LAST
            },
            RowScope {
                occurred_at_us: 0,
                ..LAST
            },
            RowScope {
                occurred_at_us: 12,
                ..LAST
            },
        ] {
            for request in [SEARCH, EXPORT] {
                let result = plan(request)?.check_rows(&[FIRST, row]);
                assert_eq!(format!("{result:?}"), "Err(Forbidden)");
            }
        }
        Ok(())
    }

    #[test]
    fn token_and_utf8_byte_budgets_are_independent() {
        let full = "é".repeat(MAX_QUERY_BYTES / 2);
        assert!(plan(Request {
            query: &full,
            ..SEARCH
        })
        .is_ok());
        for query in ["", "   ", "a a a", "a b\u{3000}c", &format!("{full}a")] {
            assert_eq!(
                plan(Request { query, ..SEARCH }).err(),
                Some(Error::InvalidQuery)
            );
        }
    }

    #[test]
    fn rejects_controls_and_invisibles_without_echoing_text() {
        for ch in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180e}',
            '\u{200b}',
            '\u{200d}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            for query in [
                format!("{ch}private"),
                format!("pri{ch}vate"),
                format!("private{ch}"),
            ] {
                let error = plan(Request {
                    query: &query,
                    ..EXPORT
                })
                .err();
                assert_eq!(format!("{error:?}"), "Some(InvalidQuery)");
            }
        }
    }
}
