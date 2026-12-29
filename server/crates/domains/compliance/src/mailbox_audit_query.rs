//! Pure planning and projection for Search-MailboxAuditLog and Search-UnifiedAuditLog.
//! Bind the validated scope and filters at the data source on every page. The
//! projector repeats those checks before exposing any part of the result.
#![forbid(unsafe_code)]

pub const MAX_WINDOW_US: i64 = 90 * 86_400 * 1_000_000;
pub const MAX_ROWS: usize = 100;

/// A mailbox search always names both IDs. A unified search requires an
/// explicit tenant grant. There is no cross-tenant or wildcard scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Mailbox { tenant_id: i64, mailbox_id: i64 },
    Tenant { tenant_id: i64 },
}

impl Scope {
    fn contains(self, target: Self) -> bool {
        let tenant_id = match target {
            Self::Mailbox {
                tenant_id,
                mailbox_id,
            } if mailbox_id > 0 => tenant_id,
            Self::Mailbox { .. } => return false,
            Self::Tenant { tenant_id } => tenant_id,
        };
        tenant_id > 0
            && match self {
                Self::Tenant { tenant_id: granted } => tenant_id == granted,
                Self::Mailbox { .. } => self == target,
            }
    }
}

/// Describes the event. An Admin event never grants the reader more access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogonType {
    Owner,
    Delegate,
    Admin,
}

impl LogonType {
    pub const ALL: [Self; 3] = [Self::Owner, Self::Delegate, Self::Admin];
}

/// Exclusive keyset boundary in descending (UTC Unix microseconds, ID) order.
/// A cursor only narrows the time range and carries no authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cursor {
    pub occurred_at_us: i64,
    pub id: i64,
}

#[derive(Clone, Copy, Debug)]
pub struct Query<'a> {
    pub scope: Scope,
    /// Half-open UTC Unix microsecond interval [start_us, end_us).
    pub start_us: i64,
    pub end_us: i64,
    pub logon_types: &'a [LogonType],
    pub limit: usize,
    pub before: Option<Cursor>,
}

impl Query<'_> {
    fn valid_key(&self, key: Cursor) -> bool {
        key.id > 0 && (self.start_us..self.end_us).contains(&key.occurred_at_us)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    ScopeDenied,
    InvalidWindow,
    InvalidLogonTypes,
    InvalidLimit,
    InvalidCursor,
    InvalidRow,
    InvalidOrder,
    TooManyRows,
}

#[derive(Debug)]
pub struct Plan<'a>(Query<'a>);

/// Supply the caller's current verified audit grant independently of the request.
pub fn plan(caller: Scope, query: Query<'_>) -> Result<Plan<'_>, Error> {
    if !caller.contains(query.scope) {
        return Err(Error::ScopeDenied);
    }
    if query.start_us < 0
        || query.end_us <= query.start_us
        || query.end_us - query.start_us > MAX_WINDOW_US
    {
        return Err(Error::InvalidWindow);
    }
    let types = query.logon_types;
    if types.is_empty()
        || types.len() > LogonType::ALL.len()
        || types
            .iter()
            .enumerate()
            .any(|(i, t)| types.iter().take(i).any(|prev| prev == t))
    {
        return Err(Error::InvalidLogonTypes);
    }
    if !(1..=MAX_ROWS).contains(&query.limit) {
        return Err(Error::InvalidLimit);
    }
    if query.before.is_some_and(|key| !query.valid_key(key)) {
        return Err(Error::InvalidCursor);
    }
    Ok(Plan(query))
}

/// Source metadata must come from the audit record and its verified mailbox
/// association. Never infer tenant or logon type from free-form details.
/// Deliberately lacks Debug so diagnostics cannot dump credential material.
#[derive(Clone, Copy)]
pub struct AuditRow<'a> {
    pub key: Cursor,
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub actor_user_id: Option<i64>,
    pub logon_type: LogonType,
    /// Server-defined action code, never a description or command line.
    pub action: &'a str,
    pub message_id: Option<i64>,
    pub details: Option<&'a str>,
}

/// Only fixed metadata leaves the projector. Omit the entire details payload,
/// including nested values, unknown credential fields and malformed JSON.
#[derive(Debug, PartialEq, Eq)]
pub struct ProjectedRow<'a> {
    pub key: Cursor,
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub actor_user_id: Option<i64>,
    pub logon_type: LogonType,
    pub action: &'a str,
    pub message_id: Option<i64>,
    pub details_redacted: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Page<'a> {
    pub rows: Vec<ProjectedRow<'a>>,
    pub next: Option<Cursor>,
}

impl<'a> Plan<'a> {
    pub fn query(&self) -> &Query<'a> {
        &self.0
    }

    /// Fetch one extra matching row to distinguish an exact page from a continuation.
    pub fn fetch_limit(&self) -> usize {
        self.0.limit + 1
    }

    pub fn project_row<'r>(&self, row: &AuditRow<'r>) -> Result<ProjectedRow<'r>, Error> {
        let query = self.query();
        if !query.scope.contains(Scope::Mailbox {
            tenant_id: row.tenant_id,
            mailbox_id: row.mailbox_id,
        }) {
            return Err(Error::ScopeDenied);
        }
        if !query.valid_key(row.key)
            || query.before.is_some_and(|before| row.key >= before)
            || !query.logon_types.contains(&row.logon_type)
            || row.actor_user_id.is_some_and(|id| id <= 0)
            || row.message_id.is_some_and(|id| id <= 0)
            || row.action.is_empty()
            || row.action.len() > 128
            || !row
                .action
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(Error::InvalidRow);
        }
        Ok(ProjectedRow {
            key: row.key,
            tenant_id: row.tenant_id,
            mailbox_id: row.mailbox_id,
            actor_user_id: row.actor_user_id,
            logon_type: row.logon_type,
            action: row.action,
            message_id: row.message_id,
            details_redacted: row.details.is_some(),
        })
    }

    /// Validate the complete ordered result, including the lookahead. A bad
    /// row fails the page without releasing earlier rows or a continuation.
    pub fn project_page<'r>(&self, source: &[AuditRow<'r>]) -> Result<Page<'r>, Error> {
        if source.len() > self.fetch_limit() {
            return Err(Error::TooManyRows);
        }
        let mut rows = Vec::with_capacity(self.0.limit);
        let mut last = None;
        for row in source {
            let projected = self.project_row(row)?;
            if last.is_some_and(|key| row.key >= key) {
                return Err(Error::InvalidOrder);
            }
            if rows.len() == self.0.limit {
                return Ok(Page { rows, next: last });
            }
            last = Some(row.key);
            rows.push(projected);
        }
        Ok(Page { rows, next: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use LogonType::{Admin, Delegate, Owner};

    const TENANT: Scope = Scope::Tenant { tenant_id: 7 };
    const MAILBOX: Scope = Scope::Mailbox {
        tenant_id: 7,
        mailbox_id: 31,
    };

    fn query(scope: Scope) -> Query<'static> {
        Query {
            scope,
            start_us: 10,
            end_us: 20,
            logon_types: &LogonType::ALL,
            limit: 2,
            before: None,
        }
    }

    fn row(id: i64, logon_type: LogonType) -> AuditRow<'static> {
        AuditRow {
            key: Cursor {
                occurred_at_us: 15,
                id,
            },
            tenant_id: 7,
            mailbox_id: 31,
            actor_user_id: Some(93),
            logon_type,
            action: "email_get",
            message_id: Some(42),
            details: None,
        }
    }

    #[test]
    fn mailbox_authority_cannot_expand_even_for_admin_events() {
        let other = Scope::Mailbox {
            tenant_id: 7,
            mailbox_id: 32,
        };
        let foreign = Scope::Mailbox {
            tenant_id: 8,
            mailbox_id: 31,
        };
        for scope in [TENANT, other, foreign] {
            let request = Query {
                logon_types: &[Admin],
                ..query(scope)
            };
            assert_eq!(plan(MAILBOX, request).unwrap_err(), Error::ScopeDenied);
        }
        for scope in [
            foreign,
            Scope::Tenant { tenant_id: 8 },
            Scope::Mailbox {
                tenant_id: 7,
                mailbox_id: 0,
            },
        ] {
            assert_eq!(plan(TENANT, query(scope)).unwrap_err(), Error::ScopeDenied);
        }
        let invalid = Scope::Tenant { tenant_id: -1 };
        assert_eq!(
            plan(invalid, query(invalid)).unwrap_err(),
            Error::ScopeDenied
        );
    }

    #[test]
    fn projection_enforces_the_narrowed_grant_and_checks_lookahead() {
        let first = row(3, Owner);
        let second = AuditRow {
            mailbox_id: 32,
            ..row(2, Delegate)
        };
        let foreign = AuditRow {
            tenant_id: 8,
            ..row(1, Admin)
        };
        let unified = plan(TENANT, query(TENANT)).unwrap();
        let page = unified.project_page(&[first, second]).unwrap();
        assert_eq!(page.rows.len(), 2);
        assert_eq!(page.next, None);
        assert_eq!(
            unified.project_page(&[first, second, foreign]),
            Err(Error::ScopeDenied)
        );
        let narrowed = plan(TENANT, query(MAILBOX)).unwrap();
        assert_eq!(narrowed.query().scope, MAILBOX);
        assert_eq!(
            narrowed.project_page(&[first, second]),
            Err(Error::ScopeDenied)
        );
        assert_eq!(narrowed.project_row(&foreign), Err(Error::ScopeDenied));
    }

    #[test]
    fn invalid_optional_ids_reject_the_entire_page_including_lookahead() {
        let planned = plan(TENANT, query(MAILBOX)).unwrap();
        let event = AuditRow {
            actor_user_id: None,
            message_id: None,
            ..row(1, Admin)
        };
        let projected = planned.project_row(&event).unwrap();
        assert_eq!(projected.actor_user_id, None);
        assert_eq!(projected.message_id, None);
        for id in [0, -1, i64::MIN] {
            for invalid in [
                AuditRow {
                    actor_user_id: Some(id),
                    ..event
                },
                AuditRow {
                    message_id: Some(id),
                    ..event
                },
            ] {
                assert_eq!(planned.project_row(&invalid), Err(Error::InvalidRow));
                assert_eq!(
                    planned.project_page(&[row(3, Owner), row(2, Delegate), invalid]),
                    Err(Error::InvalidRow)
                );
            }
        }
    }

    #[test]
    fn validates_window_without_overflow_and_uses_half_open_end() {
        for (start_us, end_us) in [
            (-1, 10),
            (10, 10),
            (20, 10),
            (0, MAX_WINDOW_US + 1),
            (i64::MIN, i64::MAX),
            (i64::MAX, i64::MIN),
        ] {
            let request = Query {
                start_us,
                end_us,
                ..query(MAILBOX)
            };
            assert_eq!(plan(MAILBOX, request).unwrap_err(), Error::InvalidWindow);
        }
        let mut request = query(MAILBOX);
        request.end_us = request.start_us + MAX_WINDOW_US;
        let planned = plan(MAILBOX, request).unwrap();
        for (time, accepted) in [
            (9, false),
            (10, true),
            (request.end_us - 1, true),
            (request.end_us, false),
        ] {
            let mut event = row(1, Owner);
            event.key.occurred_at_us = time;
            assert_eq!(planned.project_row(&event).is_ok(), accepted);
        }
    }

    #[test]
    fn logon_selection_is_explicit_and_bounded() {
        for types in [&[][..], &[Owner, Owner], &[Owner, Delegate, Admin, Owner]] {
            let request = Query {
                logon_types: types,
                ..query(MAILBOX)
            };
            assert_eq!(
                plan(MAILBOX, request).unwrap_err(),
                Error::InvalidLogonTypes
            );
        }
        let request = Query {
            logon_types: &[Delegate, Admin],
            ..query(MAILBOX)
        };
        let planned = plan(MAILBOX, request).unwrap();
        assert_eq!(planned.project_row(&row(3, Owner)), Err(Error::InvalidRow));
        let page = planned
            .project_page(&[row(2, Delegate), row(1, Admin)])
            .unwrap();
        assert_eq!(page.rows[0].logon_type, Delegate);
        assert_eq!(page.rows[1].logon_type, Admin);
    }

    #[test]
    fn rejects_invalid_limits_cursors_and_oversized_batches() {
        let mut request = query(MAILBOX);
        for limit in [0, MAX_ROWS + 1, usize::MAX] {
            request.limit = limit;
            assert_eq!(plan(MAILBOX, request).unwrap_err(), Error::InvalidLimit);
        }
        request.limit = MAX_ROWS;
        let planned = plan(MAILBOX, request).unwrap();
        assert_eq!(planned.fetch_limit(), MAX_ROWS + 1);
        assert_eq!(
            planned.project_page(&[row(1, Owner); MAX_ROWS + 2]),
            Err(Error::TooManyRows)
        );
        for (occurred_at_us, id) in [(9, 1), (20, 1), (15, 0), (15, -1)] {
            request.before = Some(Cursor { occurred_at_us, id });
            assert_eq!(plan(MAILBOX, request).unwrap_err(), Error::InvalidCursor);
        }
    }

    #[test]
    fn pagination_breaks_ties_without_skipping_the_lookahead() {
        let mut request = query(MAILBOX);
        let source = [row(3, Owner), row(2, Delegate), row(1, Admin)];
        let first = plan(MAILBOX, request)
            .unwrap()
            .project_page(&source)
            .unwrap();
        assert_eq!(first.rows.len(), 2);
        assert_eq!(first.next, Some(source[1].key));
        request.before = first.next;
        let next = plan(MAILBOX, request).unwrap();
        assert_eq!(next.project_row(&source[1]), Err(Error::InvalidRow));
        assert_eq!(next.project_row(&source[0]), Err(Error::InvalidRow));
        let mut older = row(9, Owner);
        older.key.occurred_at_us = 14;
        let page = next.project_page(&[source[2], older]).unwrap();
        assert_eq!(page.rows[0].key, source[2].key);
        assert_eq!(page.next, None);
        for bad in [source[2], source[1]] {
            let initial = plan(MAILBOX, query(MAILBOX)).unwrap();
            assert_eq!(
                initial.project_page(&[source[2], bad]),
                Err(Error::InvalidOrder)
            );
        }
    }

    #[test]
    fn projects_only_metadata_even_for_nested_or_malformed_details() {
        let planned = plan(MAILBOX, query(MAILBOX)).unwrap();
        let event = row(1, Delegate);
        let mut expected = planned.project_row(&event).unwrap();
        assert!(!expected.details_redacted);
        assert_eq!(expected.action, "email_get");
        assert_eq!(expected.actor_user_id, Some(93));
        assert_eq!(expected.message_id, Some(42));
        expected.details_redacted = true;
        for details in [
            r#"{"Password":"sentinel","nested":[{"client_SECRET":"sentinel"}]}"#,
            r#"{"Credentials":{"accessToken":"sentinel","privateKey":"sentinel"}}"#,
            "malformed sentinel",
        ] {
            let raw = AuditRow {
                details: Some(details),
                ..event
            };
            let projected = planned.project_row(&raw).unwrap();
            assert_eq!(projected, expected);
            assert!(!format!("{projected:?}").contains("sentinel"));
        }
        let invalid = AuditRow {
            action: "email_get\nAuthorization: sentinel",
            ..event
        };
        assert_eq!(planned.project_row(&invalid), Err(Error::InvalidRow));
    }
}
