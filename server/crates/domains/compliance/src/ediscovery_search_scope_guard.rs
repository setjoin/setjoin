//! Pure admission for one eDiscovery search start. Recheck live grants and
//! directory evidence at execution. Commit the audit with the search before
//! enqueueing it. Result reads and exports require separate authorization.
#![forbid(unsafe_code)]

pub use crate::discovery_scope_cap::{
    Expr, Location, MAX_DEPTH, MAX_MAILBOXES as MAX_CUSTODIANS, MAX_WINDOW_SECONDS,
};
use crate::discovery_scope_cap::{MAX_PREFIXES, MAX_QUERY_BYTES, MAX_TERMS, MIN_PREFIX_CHARS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub enum Scope<'a> {
    /// Explicit, distinct mailbox IDs. An empty list never means all.
    Custodians(&'a [i64]),
    AllTenant,
}

/// Half-open UTC interval. A standalone "*" means match all. Other leaves
/// are single words with an optional trailing prefix wildcard. Both match-all
/// and all-tenant scopes independently require two writers.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub scope: Scope<'a>,
    pub start_unix_seconds: i64,
    pub end_unix_seconds: i64,
    pub query: Expr<'a>,
    /// Explicit opt-in. This flag alone conveys no authority.
    pub dual_approval: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidTime,
    InvalidWindow,
    InvalidCustodians,
    InvalidApproval,
    InvalidQuery,
    TooDeep,
    QueryTooLarge,
}

/// Aggregate fields for the audit writer. Attach authenticated identities
/// separately. Denials carry only the fixed codes above.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditDescriptor {
    pub custodians: usize,
    pub window_seconds: i64,
    pub query_depth: usize,
    pub all_tenant: bool,
    pub match_all: bool,
    pub dual_approval: bool,
}

#[must_use]
pub struct Plan<'a> {
    request: Request<'a>,
    locations: &'a [Location],
    audit: AuditDescriptor,
}

impl<'a> Plan<'a> {
    pub fn audit(&self) -> AuditDescriptor {
        self.audit
    }

    /// The executable scope always names concrete, tenant-bound mailboxes.
    /// Bind these and the interval outside the entire Boolean expression.
    /// Never expand the original scope again when paging through the results.
    pub fn locations(&self) -> &'a [Location] {
        self.locations
    }

    pub fn request(&self) -> &Request<'a> {
        &self.request
    }

    pub fn covers(&self, location: Location, received_unix_seconds: i64) -> bool {
        (self.request.start_unix_seconds..self.request.end_unix_seconds)
            .contains(&received_unix_seconds)
            && self.locations.contains(&location)
    }
}

#[derive(Clone, Copy)]
struct Writer {
    actor: ActorId,
    tenant_id: i64,
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Error> {
    if guest || impersonator.is_some() || agent_grant_id.is_some() || user != admin {
        return Err(Error::Forbidden);
    }
    Ok(())
}

fn writer(user: &UserPrincipal, admin: &AdminPrincipal) -> Result<Writer, Error> {
    require_direct_user(
        (user.user(), user.generation()),
        (admin.actor(), admin.generation()),
        user.is_guest(),
        user.impersonator(),
        user.agent_grant_id(),
    )?;
    authorize(
        user.user(),
        user.domain_id(),
        |required| admin.require_global_permission(required).is_ok(),
        admin.sod_enforced(),
        admin.active_sod_classes().contains("security"),
    )
}

fn authorize(
    actor: ActorId,
    tenant: Option<i64>,
    has_global: impl FnOnce(&[&str]) -> bool,
    sod_enforced: bool,
    security_class: bool,
) -> Result<Writer, Error> {
    let tenant_id = tenant.filter(|id| *id > 0).ok_or(Error::Forbidden)?;
    if (sod_enforced && !security_class) || !has_global(&["compliance.write"]) {
        return Err(Error::Forbidden);
    }
    Ok(Writer { actor, tenant_id })
}

/// Supply live principals from each signer's own authenticated session. The
/// second pair must come from a verified approval for this exact request.
/// Resolve only within the supplied tenant. Read at most MAX_CUSTODIANS + 1
/// rows to detect overflow. Return None on incomplete, stale or ambiguous
/// evidence, including a truncated all-tenant expansion.
pub fn admit<'a>(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    request: Request<'a>,
    second: Option<(&UserPrincipal, &AdminPrincipal)>,
    now_unix_seconds: i64,
    resolve: impl FnOnce(i64, Scope<'a>) -> Option<&'a [Location]>,
) -> Result<Plan<'a>, Error> {
    let first = writer(user, admin)?;
    let other = second.map(|(u, a)| writer(u, a)).transpose()?;
    admit_for(first, request, other, now_unix_seconds, resolve)
}

fn admit_for<'a>(
    first: Writer,
    request: Request<'a>,
    second: Option<Writer>,
    now: i64,
    resolve: impl FnOnce(i64, Scope<'a>) -> Option<&'a [Location]>,
) -> Result<Plan<'a>, Error> {
    if !(0..=MAX_UNIX_SECONDS).contains(&now) {
        return Err(Error::InvalidTime);
    }
    let all_tenant = matches!(request.scope, Scope::AllTenant);
    let match_all = matches!(request.query, Expr::Term("*"));
    if request.dual_approval != second.is_some()
        || ((all_tenant || match_all) && !request.dual_approval)
        || second.is_some_and(|s| s.tenant_id != first.tenant_id || s.actor == first.actor)
    {
        return Err(Error::InvalidApproval);
    }

    let window_seconds = request
        .end_unix_seconds
        .checked_sub(request.start_unix_seconds)
        .ok_or(Error::InvalidWindow)?;
    if request.start_unix_seconds < 0
        || request.end_unix_seconds > MAX_UNIX_SECONDS
        || !(1..=MAX_WINDOW_SECONDS).contains(&window_seconds)
    {
        return Err(Error::InvalidWindow);
    }
    if let Scope::Custodians(ids) = request.scope {
        if !(1..=MAX_CUSTODIANS).contains(&ids.len()) {
            return Err(Error::InvalidCustodians);
        }
        let mut remaining = ids;
        while let Some((&id, rest)) = remaining.split_first() {
            if id <= 0 || rest.contains(&id) {
                return Err(Error::InvalidCustodians);
            }
            remaining = rest;
        }
    }
    let query_depth = if match_all {
        0
    } else {
        Budget::default().check(request.query, 0)?
    };

    let locations = resolve(first.tenant_id, request.scope).ok_or(Error::Forbidden)?;
    check_locations(first.tenant_id, request.scope, locations)?;
    Ok(Plan {
        request,
        locations,
        audit: AuditDescriptor {
            custodians: locations.len(),
            window_seconds,
            query_depth,
            all_tenant,
            match_all,
            dual_approval: second.is_some(),
        },
    })
}

// Use the same denial for missing, conflicting and foreign directory facts.
// Both sets are capped at 256 so duplicate checks require no allocation.
fn check_locations(tenant_id: i64, scope: Scope<'_>, locations: &[Location]) -> Result<(), Error> {
    if !(1..=MAX_CUSTODIANS).contains(&locations.len()) {
        return Err(Error::Forbidden);
    }
    let mut remaining = locations;
    while let Some((location, rest)) = remaining.split_first() {
        if location.tenant_id != tenant_id || location.mailbox_id <= 0 || rest.contains(location) {
            return Err(Error::Forbidden);
        }
        remaining = rest;
    }
    if let Scope::Custodians(ids) = scope {
        if ids.len() != locations.len()
            || locations.iter().any(|loc| !ids.contains(&loc.mailbox_id))
        {
            return Err(Error::Forbidden);
        }
    }
    Ok(())
}

// Depth counts operators on a path. Charge every occurrence of a shared
// subtree against one budget, including terms under NOT.
#[derive(Default)]
struct Budget {
    terms: usize,
    bytes: usize,
    prefixes: usize,
}

impl Budget {
    fn check(&mut self, expr: Expr<'_>, depth: usize) -> Result<usize, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        let descend = || depth.checked_add(1).ok_or(Error::TooDeep);
        match expr {
            Expr::Term(text) => {
                self.term(text)?;
                Ok(depth)
            }
            Expr::Not(child) => self.check(*child, descend()?),
            Expr::And(children) | Expr::Or(children) => {
                if children.len() < 2 {
                    return Err(Error::InvalidQuery);
                }
                if children.len() > MAX_TERMS {
                    return Err(Error::QueryTooLarge);
                }
                let next = descend()?;
                let mut deepest = depth;
                for child in children {
                    deepest = deepest.max(self.check(*child, next)?);
                }
                Ok(deepest)
            }
        }
    }

    fn term(&mut self, text: &str) -> Result<(), Error> {
        self.terms = self.terms.checked_add(1).ok_or(Error::QueryTooLarge)?;
        self.bytes = self
            .bytes
            .checked_add(text.len())
            .ok_or(Error::QueryTooLarge)?;
        if self.terms > MAX_TERMS || self.bytes > MAX_QUERY_BYTES {
            return Err(Error::QueryTooLarge);
        }
        let word = if let Some(prefix) = text.strip_suffix('*') {
            self.prefixes = self.prefixes.checked_add(1).ok_or(Error::QueryTooLarge)?;
            if self.prefixes > MAX_PREFIXES || prefix.chars().count() < MIN_PREFIX_CHARS {
                return Err(Error::InvalidQuery);
            }
            prefix
        } else {
            text
        };
        if word.is_empty() || !word.chars().all(char::is_alphanumeric) {
            return Err(Error::InvalidQuery);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: Location = Location {
        tenant_id: 7,
        mailbox_id: 9_007_199_254_740_993,
    };
    const LAST: Location = Location {
        tenant_id: 7,
        mailbox_id: i64::MAX,
    };
    const FOREIGN: Location = Location {
        tenant_id: 8,
        ..FIRST
    };
    const REQUEST: Request<'static> = Request {
        scope: Scope::Custodians(&[FIRST.mailbox_id, LAST.mailbox_id]),
        start_unix_seconds: 10,
        end_unix_seconds: 10 + MAX_WINDOW_SECONDS,
        query: Expr::Term("Confidential"),
        dual_approval: false,
    };
    const WILDCARD: Request<'static> = Request {
        scope: Scope::AllTenant,
        query: Expr::Term("*"),
        dual_approval: true,
        ..REQUEST
    };

    fn signer(id: i64) -> Writer {
        Writer {
            actor: ActorId::new(id).unwrap(),
            tenant_id: 7,
        }
    }

    fn start(request: Request<'_>) -> Result<Plan<'_>, Error> {
        admit_for(signer(1), request, None, MAX_UNIX_SECONDS, |tenant, _| {
            assert_eq!(tenant, 7);
            Some(&[LAST, FIRST])
        })
    }

    fn denied_before_lookup(request: Request<'_>, second: Option<Writer>, now: i64, error: Error) {
        let result = admit_for(signer(1), request, second, now, |_, _| {
            panic!("unexpected directory lookup")
        });
        assert_eq!(result.err(), Some(error));
    }

    #[test]
    fn direct_user_requires_the_same_actor_and_generation() {
        let user = (signer(1).actor, Generation(7));
        assert_eq!(require_direct_user(user, user, false, None, None), Ok(()));
        for (admin, guest, impersonator, grant) in [
            (user, true, None, None),
            (user, false, Some(signer(2).actor), None),
            (user, false, None, Some("")),
            (user, false, None, Some("delegated")),
            ((signer(2).actor, user.1), false, None, None),
            ((user.0, Generation(8)), false, None, None),
        ] {
            assert_eq!(
                require_direct_user(user, admin, guest, impersonator, grant),
                Err(Error::Forbidden)
            );
        }
    }

    #[test]
    fn requires_exact_global_write_and_security_class_when_enforced() {
        let actor = signer(1).actor;
        let global = |wanted: &[&str]| wanted == ["compliance.write"];
        for permission in [
            "compliance.read",
            "mail.export",
            "audit.export",
            "chat.ediscovery",
            "",
        ] {
            let other = |wanted: &[&str]| wanted.contains(&permission);
            assert_eq!(
                authorize(actor, Some(7), other, false, false).err(),
                Some(Error::Forbidden)
            );
        }
        for tenant in [None, Some(-1), Some(0)] {
            assert_eq!(
                authorize(actor, tenant, global, true, true).err(),
                Some(Error::Forbidden)
            );
        }
        assert_eq!(
            authorize(actor, Some(7), global, true, false).err(),
            Some(Error::Forbidden)
        );
        assert!(authorize(actor, Some(7), global, true, true).is_ok());
        assert!(authorize(actor, Some(7), global, false, false).is_ok());
    }

    #[test]
    fn wildcard_requires_both_opt_in_and_a_distinct_same_tenant_signer() {
        let foreign = Writer {
            tenant_id: 8,
            ..signer(2)
        };
        for request in [
            WILDCARD,
            Request {
                query: REQUEST.query,
                ..WILDCARD
            },
            Request {
                scope: REQUEST.scope,
                ..WILDCARD
            },
        ] {
            for second in [None, Some(signer(1)), Some(foreign)] {
                denied_before_lookup(request, second, 0, Error::InvalidApproval);
            }
            let single = Request {
                dual_approval: false,
                ..request
            };
            for second in [None, Some(signer(2))] {
                denied_before_lookup(single, second, 0, Error::InvalidApproval);
            }
        }
        denied_before_lookup(REQUEST, Some(signer(2)), 0, Error::InvalidApproval);
    }

    #[test]
    fn approved_all_tenant_is_frozen_to_bounded_locations() -> Result<(), Error> {
        let plan = admit_for(signer(1), WILDCARD, Some(signer(2)), 0, |tenant, scope| {
            assert_eq!(tenant, 7);
            assert!(matches!(scope, Scope::AllTenant));
            Some(&[FIRST])
        })?;
        assert_eq!(
            plan.audit(),
            AuditDescriptor {
                custodians: 1,
                window_seconds: MAX_WINDOW_SECONDS,
                query_depth: 0,
                all_tenant: true,
                match_all: true,
                dual_approval: true,
            }
        );
        assert!(plan.covers(FIRST, 10));
        assert!(!plan.covers(FOREIGN, 10));
        assert!(!plan.covers(LAST, 10));
        for rows in [
            None,
            Some(&[][..]),
            Some(&[FIRST, FIRST]),
            Some(&[FOREIGN]),
            Some(&[Location {
                mailbox_id: 0,
                ..FIRST
            }]),
        ] {
            assert_eq!(
                admit_for(signer(1), WILDCARD, Some(signer(2)), 0, |_, _| rows).err(),
                Some(Error::Forbidden)
            );
        }
        Ok(())
    }

    #[test]
    fn requires_exact_directory_coverage_and_redacts_failures() {
        for rows in [
            None,
            Some(&[][..]),
            Some(&[FIRST]),
            Some(&[FIRST, FIRST]),
            Some(&[LAST, FOREIGN]),
            Some(&[
                LAST,
                Location {
                    mailbox_id: 42,
                    ..FIRST
                },
            ]),
            Some(&[LAST, FIRST, FOREIGN]),
        ] {
            let error = admit_for(signer(1), REQUEST, None, 0, |_, _| rows).err();
            assert_eq!(error, Some(Error::Forbidden));
            assert_eq!(format!("{error:?}"), "Some(Forbidden)");
        }
        let error = start(Request {
            query: Expr::Term("Confidential?"),
            ..REQUEST
        })
        .err();
        assert_eq!(format!("{error:?}"), "Some(InvalidQuery)");
        let audit = format!("{:?}", start(REQUEST).unwrap().audit());
        assert!(!audit.contains("Confidential"));
        assert!(!audit.contains(&FIRST.mailbox_id.to_string()));
    }

    #[test]
    fn rejects_bad_ids_before_resolution_and_accepts_a_full_batch() {
        let mut ids: Vec<_> = (1_i64..).take(MAX_CUSTODIANS).collect();
        for ids in [&[][..], &[0], &[-1], &[1, 2, 1]] {
            denied_before_lookup(
                Request {
                    scope: Scope::Custodians(ids),
                    ..REQUEST
                },
                None,
                0,
                Error::InvalidCustodians,
            );
        }
        let mut locations: Vec<_> = ids
            .iter()
            .map(|&mailbox_id| Location {
                tenant_id: 7,
                mailbox_id,
            })
            .collect();
        let full = Request {
            scope: Scope::Custodians(&ids),
            ..REQUEST
        };
        for request in [full, WILDCARD] {
            let second = request.dual_approval.then(|| signer(2));
            let plan = admit_for(signer(1), request, second, 0, |_, _| Some(&locations)).unwrap();
            assert_eq!(plan.locations().len(), MAX_CUSTODIANS);
        }
        // Keep the extra ID distinct so duplicate rejection cannot mask a
        // missing cap on either the request or the directory expansion.
        ids.push(LAST.mailbox_id);
        locations.push(LAST);
        denied_before_lookup(
            Request {
                scope: Scope::Custodians(&ids),
                ..REQUEST
            },
            None,
            0,
            Error::InvalidCustodians,
        );
        assert_eq!(
            admit_for(signer(1), WILDCARD, Some(signer(2)), 0, |_, _| Some(
                &locations
            ))
            .err(),
            Some(Error::Forbidden)
        );
    }

    #[test]
    fn validates_clock_and_checked_half_open_window_before_lookup() {
        for now in [-1, MAX_UNIX_SECONDS + 1] {
            denied_before_lookup(REQUEST, None, now, Error::InvalidTime);
        }
        for (start_unix_seconds, end_unix_seconds) in [
            (-1, 1),
            (0, 0),
            (2, 1),
            (0, MAX_WINDOW_SECONDS + 1),
            (MAX_UNIX_SECONDS, MAX_UNIX_SECONDS + 1),
            (i64::MIN, i64::MAX),
            (i64::MAX, i64::MIN),
        ] {
            denied_before_lookup(
                Request {
                    start_unix_seconds,
                    end_unix_seconds,
                    ..REQUEST
                },
                None,
                0,
                Error::InvalidWindow,
            );
        }
        let plan = start(REQUEST).unwrap();
        assert!(!plan.covers(FIRST, 9));
        assert!(plan.covers(FIRST, 10));
        assert!(plan.covers(LAST, REQUEST.end_unix_seconds - 1));
        assert!(!plan.covers(LAST, REQUEST.end_unix_seconds));
        assert!(!plan.covers(FOREIGN, 10));
    }

    #[test]
    fn counts_every_operator_on_the_deepest_path() {
        fn nested(levels: usize, query: Expr<'_>) -> Result<usize, Error> {
            if levels == 0 {
                return start(Request { query, ..REQUEST }).map(|plan| plan.audit().query_depth);
            }
            nested(levels - 1, Expr::Not(&query))
        }
        let branch = Expr::Or(&[Expr::Term("abc*"), Expr::Not(&Expr::Term("draft"))]);
        assert_eq!(nested(MAX_DEPTH - 2, branch), Ok(MAX_DEPTH));
        assert_eq!(nested(MAX_DEPTH - 1, branch), Err(Error::TooDeep));
    }

    #[test]
    fn bounds_total_work_across_branches_and_rejects_hidden_wildcards() {
        let leaf = Expr::Term("abc");
        let terms = [leaf; MAX_TERMS / 2];
        let group = Expr::And(&terms);
        let full = "猫".repeat(MAX_QUERY_BYTES / 3);
        let full = Expr::Term(&full);
        for query in [
            Expr::Or(&[group, group, group]),
            Expr::And(&[leaf; MAX_TERMS + 1]),
            Expr::And(&[full, leaf]),
        ] {
            denied_before_lookup(Request { query, ..REQUEST }, None, 0, Error::QueryTooLarge);
        }
        for query in [
            Expr::And(&[]),
            Expr::Or(&[leaf]),
            Expr::Not(&Expr::Term("*")),
            Expr::Or(&[leaf, Expr::Term("*")]),
            Expr::And(&[Expr::Term("abc*"); MAX_PREFIXES + 1]),
        ] {
            denied_before_lookup(
                Request { query, ..WILDCARD },
                Some(signer(2)),
                0,
                Error::InvalidQuery,
            );
        }
        for text in [
            "",
            "a b",
            "mailbox:1",
            "ab*",
            "abc**",
            "a?b",
            "a\tb",
            "a\u{202e}b",
        ] {
            denied_before_lookup(
                Request {
                    query: Expr::Term(text),
                    ..REQUEST
                },
                None,
                0,
                Error::InvalidQuery,
            );
        }
    }
}
