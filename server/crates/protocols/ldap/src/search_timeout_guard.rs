//! Admission for decoded LDAP GAL requests. Share one guard across all binds
//! for a tenant. Resolve the principal from the current authenticated session,
//! never from the search base. Directory visibility and control checks still
//! apply. This module does not install itself on the listener.
#![forbid(unsafe_code)]

use crate::ad_schema_map::{map_ad_attributes, AdAttributes};
use crate::gal_filter::{
    MAX_ASSERTION_BYTES, MAX_DEPTH, MAX_NODES, MAX_REQUESTED_ATTRIBUTES, MAX_WILDCARDS,
};
use crate::schema_attr_validator::{validate_dn, validate_oid};
use crate::vlv_sort_plan::MAX_DN_BYTES;
use ldap3_proto::proto::{
    LdapBindCred, LdapBindRequest, LdapDerefAliases, LdapFilter, LdapResultCode, LdapSearchRequest,
    LdapSearchScope,
};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, SemaphorePermit};
use LdapResultCode::{
    AdminLimitExceeded, InappropriateAuthentication, InvalidDNSyntax, ProtocolError,
};

pub const MAX_SIZE_LIMIT: i32 = 1_000;
pub const MAX_TIME_LIMIT_SECONDS: i32 = 300;
pub const MAX_TENANT_SLOTS: usize = 128;
const MAX_PASSWORD_BYTES: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SearchPolicy {
    pub max_entries: i32,
    pub max_seconds: i32,
    pub tenant_slots: usize,
}

impl Default for SearchPolicy {
    fn default() -> Self {
        Self {
            max_entries: MAX_SIZE_LIMIT,
            max_seconds: 30,
            tenant_slots: 16,
        }
    }
}

#[derive(Clone, Copy)]
pub struct SearchPrincipal {
    pub tenant_id: i64,
    pub user_id: i64,
}

/// Preflight only. Clear the old principal on every Bind and require TLS and
/// successful credential verification before installing a new principal.
pub fn validate_bind(request: &LdapBindRequest) -> Result<(), LdapResultCode> {
    if request.version != 3 {
        return Err(ProtocolError);
    }
    let LdapBindCred::Simple(password) = &request.cred else {
        return Err(LdapResultCode::AuthMethodNotSupported);
    };
    if request.dn.len() > MAX_DN_BYTES
        || password.len() > MAX_PASSWORD_BYTES
        || password.trim().is_empty()
        || password.chars().any(forbidden_text)
    {
        return Err(InappropriateAuthentication);
    }
    // A leading CN is always a DN to the listener. Other simple addresses
    // may legitimately have '=' in the local part.
    let leading_cn = request
        .dn
        .split_once('=')
        .is_some_and(|(attr, _)| attr.eq_ignore_ascii_case("cn"));
    if !leading_cn
        && request.dn.contains('@')
        && map_ad_attributes(AdAttributes {
            mail: Some(&request.dn),
            ..Default::default()
        })
        .is_ok()
    {
        return Ok(());
    }
    validate_name(&request.dn).map_err(|_| InappropriateAuthentication)
}

fn validate_name(dn: &str) -> Result<(), LdapResultCode> {
    validate_dn(dn).map_err(|_| InvalidDNSyntax)?;
    // The schema validator owns syntax. Apply this guard's extra character
    // restrictions to the decoded octets too, without reinterpreting escapes.
    let mut decoded = Vec::new();
    let text = if dn.contains('\\') {
        decoded
            .try_reserve_exact(dn.len())
            .map_err(|_| AdminLimitExceeded)?;
        let mut bytes = dn.bytes();
        while let Some(byte) = bytes.next() {
            if byte != b'\\' {
                decoded.push(byte);
                continue;
            }
            let first = bytes.next().ok_or(InvalidDNSyntax)?;
            if first.is_ascii_hexdigit() {
                let pair = [first, bytes.next().ok_or(InvalidDNSyntax)?];
                let hex = std::str::from_utf8(&pair).map_err(|_| InvalidDNSyntax)?;
                decoded.push(u8::from_str_radix(hex, 16).map_err(|_| InvalidDNSyntax)?);
            } else {
                decoded.push(first);
            }
        }
        std::str::from_utf8(&decoded).map_err(|_| InvalidDNSyntax)?
    } else {
        dn
    };
    if text.chars().any(forbidden_name) {
        return Err(InvalidDNSyntax);
    }
    Ok(())
}

fn forbidden_text(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{206f}' | '\u{feff}')
}

fn forbidden_name(c: char) -> bool {
    forbidden_text(c)
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{180e}' | '\u{200b}'
            | '\u{2060}'..='\u{2065}' | '\u{e0000}'..='\u{e007f}')
}

pub struct SearchTimeoutGuard {
    tenant_id: i64,
    policy: SearchPolicy,
    slots: Semaphore,
}

impl SearchTimeoutGuard {
    pub fn new(tenant_id: i64, policy: SearchPolicy) -> Result<Self, LdapResultCode> {
        if tenant_id <= 0
            || !(1..=MAX_SIZE_LIMIT).contains(&policy.max_entries)
            || !(1..=MAX_TIME_LIMIT_SECONDS).contains(&policy.max_seconds)
            || !(1..=MAX_TENANT_SLOTS).contains(&policy.tenant_slots)
        {
            return Err(LdapResultCode::OperationsError);
        }
        Ok(Self {
            tenant_id,
            policy,
            slots: Semaphore::new(policy.tenant_slots),
        })
    }

    /// Only success rewrites the request. Zero means no client limit, never
    /// unlimited server work. The GAL does not follow aliases in either phase.
    pub fn admit(
        &self,
        principal: Option<SearchPrincipal>,
        request: &mut LdapSearchRequest,
    ) -> Result<SearchPermit<'_>, LdapResultCode> {
        let start = Instant::now();
        if !principal.is_some_and(|p| p.tenant_id == self.tenant_id && p.user_id > 0) {
            return Err(LdapResultCode::InsufficentAccessRights);
        }
        match request.scope {
            LdapSearchScope::Base | LdapSearchScope::OneLevel => {}
            LdapSearchScope::Subtree if !request.base.is_empty() => {}
            _ => return Err(LdapResultCode::UnwillingToPerform),
        }
        if !request.base.is_empty() {
            validate_name(&request.base)?;
        }
        let entries = clamp_limit(request.sizelimit, self.policy.max_entries)?;
        let seconds = clamp_limit(request.timelimit, self.policy.max_seconds)?;
        if request.attrs.len() > MAX_REQUESTED_ATTRIBUTES {
            return Err(AdminLimitExceeded);
        }
        for attr in &request.attrs {
            if attr != "*" && attr != "+" {
                validate_oid(attr).map_err(|_| ProtocolError)?;
            }
        }
        FilterBudget {
            nodes: MAX_NODES,
            wildcards: MAX_WILDCARDS,
        }
        .visit(&request.filter, 1)?;

        let duration = Duration::from_secs(u64::try_from(seconds).map_err(|_| ProtocolError)?);
        let deadline = start
            .checked_add(duration)
            .ok_or(LdapResultCode::TimeLimitExceeded)?;
        let permit = SearchPermit {
            _slot: self.slots.try_acquire().map_err(|_| LdapResultCode::Busy)?,
            deadline,
            remaining: u32::try_from(entries).map_err(|_| ProtocolError)?,
        };
        permit.check_time()?;
        request.sizelimit = entries;
        request.timelimit = seconds;
        request.aliases = LdapDerefAliases::Never;
        Ok(permit)
    }
}

fn clamp_limit(requested: i32, cap: i32) -> Result<i32, LdapResultCode> {
    match requested {
        ..0 => Err(ProtocolError),
        0 => Ok(cap),
        n => Ok(n.min(cap)),
    }
}

/// Hold through the final write. Cancellation or disconnect releases the slot
/// on drop. Use the absolute deadline to time out pending directory I/O too.
#[must_use]
pub struct SearchPermit<'a> {
    _slot: SemaphorePermit<'a>,
    deadline: Instant,
    remaining: u32,
}

impl SearchPermit<'_> {
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn check_time(&self) -> Result<(), LdapResultCode> {
        if Instant::now() >= self.deadline {
            return Err(LdapResultCode::TimeLimitExceeded);
        }
        Ok(())
    }

    /// Charge each visible entry before emission, across all result sources.
    pub fn charge_entry(&mut self) -> Result<(), LdapResultCode> {
        self.check_time()?;
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(LdapResultCode::SizeLimitExceeded)?;
        Ok(())
    }
}

// Unlike the Outlook attribute allowlist, admission also covers discovery
// filters such as (objectClass=*). Bound the decoded tree before SQL planning.
struct FilterBudget {
    nodes: usize,
    wildcards: usize,
}

impl FilterBudget {
    fn visit(&mut self, filter: &LdapFilter, depth: usize) -> Result<(), LdapResultCode> {
        if depth > MAX_DEPTH {
            return Err(AdminLimitExceeded);
        }
        self.nodes = self.nodes.checked_sub(1).ok_or(AdminLimitExceeded)?;
        let next = depth.checked_add(1).ok_or(AdminLimitExceeded)?;
        match filter {
            LdapFilter::And(children) | LdapFilter::Or(children) => {
                if children.is_empty() {
                    return Err(ProtocolError);
                }
                if children.len() > self.nodes {
                    return Err(AdminLimitExceeded);
                }
                for child in children {
                    self.visit(child, next)?;
                }
                Ok(())
            }
            LdapFilter::Not(child) => self.visit(child, next),
            LdapFilter::Present(name) => {
                validate_oid(name).map_err(|_| ProtocolError)?;
                self.charge_wildcards(1)
            }
            LdapFilter::Equality(name, value) | LdapFilter::Approx(name, value) => {
                self.assertion(name, std::iter::once(value), &[])
            }
            LdapFilter::Substring(name, parts) => {
                // One gap plus one for each interior component. Charge before
                // iterating so even empty fragments cannot bypass the bound.
                self.charge_wildcards(parts.any.len().checked_add(1).ok_or(AdminLimitExceeded)?)?;
                self.assertion(name, parts.initial.iter().chain(&parts.final_), &parts.any)
            }
            _ => Err(LdapResultCode::InappropriateMatching),
        }
    }

    fn charge_wildcards(&mut self, count: usize) -> Result<(), LdapResultCode> {
        self.wildcards = self
            .wildcards
            .checked_sub(count)
            .ok_or(AdminLimitExceeded)?;
        Ok(())
    }

    fn assertion<'a>(
        &mut self,
        name: &str,
        endpoints: impl Iterator<Item = &'a String>,
        any: &'a [String],
    ) -> Result<(), LdapResultCode> {
        validate_oid(name).map_err(|_| ProtocolError)?;
        let mut bytes = MAX_ASSERTION_BYTES;
        for (part, interior) in endpoints
            .map(|s| (s, false))
            .chain(any.iter().map(|s| (s, true)))
        {
            bytes = bytes.checked_sub(part.len()).ok_or(AdminLimitExceeded)?;
            // A space between wildcards is significant, as in (cn=John* *Smith).
            if part.is_empty()
                || (!interior && part.trim().is_empty())
                || part.chars().any(forbidden_name)
                || part.contains('*')
            {
                return Err(ProtocolError);
            }
            // The current directory matcher uses ILIKE for textual searches.
            self.charge_wildcards(part.matches(['%', '_']).count())?;
        }
        if bytes == MAX_ASSERTION_BYTES {
            return Err(ProtocolError);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3_proto::proto::LdapSubstringFilter;
    use LdapResultCode::{
        Busy, InappropriateMatching, InsufficentAccessRights, OperationsError, SizeLimitExceeded,
        TimeLimitExceeded, UnwillingToPerform,
    };

    const POLICY: SearchPolicy = SearchPolicy {
        max_entries: 50,
        max_seconds: 10,
        tenant_slots: 1,
    };
    const USER: SearchPrincipal = SearchPrincipal {
        tenant_id: 7,
        user_id: 42,
    };

    fn request() -> LdapSearchRequest {
        LdapSearchRequest {
            base: "ou=People,dc=example,dc=test".into(),
            scope: LdapSearchScope::Subtree,
            aliases: LdapDerefAliases::Always,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: LdapFilter::Present("objectClass".into()),
            attrs: vec![],
        }
    }

    #[test]
    fn rejects_invalid_policy_before_serving_any_requests() {
        for tenant in [0, -1] {
            assert_eq!(
                SearchTimeoutGuard::new(tenant, POLICY).err(),
                Some(OperationsError)
            );
        }
        for max_entries in [-1, 0, MAX_SIZE_LIMIT + 1] {
            let policy = SearchPolicy {
                max_entries,
                ..POLICY
            };
            assert_eq!(
                SearchTimeoutGuard::new(7, policy).err(),
                Some(OperationsError)
            );
        }
        for max_seconds in [-1, 0, MAX_TIME_LIMIT_SECONDS + 1] {
            let policy = SearchPolicy {
                max_seconds,
                ..POLICY
            };
            assert_eq!(
                SearchTimeoutGuard::new(7, policy).err(),
                Some(OperationsError)
            );
        }
        for tenant_slots in [0, MAX_TENANT_SLOTS + 1, usize::MAX] {
            let policy = SearchPolicy {
                tenant_slots,
                ..POLICY
            };
            assert_eq!(
                SearchTimeoutGuard::new(7, policy).err(),
                Some(OperationsError)
            );
        }
        assert!(SearchTimeoutGuard::new(7, SearchPolicy::default()).is_ok());
    }

    #[test]
    fn simple_bind_requires_both_fields_and_safe_text() {
        let mut bind = LdapBindRequest {
            version: 3,
            dn: "person@example.test".into(),
            cred: LdapBindCred::Simple("x".into()),
        };
        assert_eq!(validate_bind(&bind), Ok(()));
        for name in ["", " ", "cn=a\n", r"CN=bad\00", "a\u{2067}b"] {
            bind.dn = name.into();
            assert_eq!(validate_bind(&bind), Err(InappropriateAuthentication));
        }
        bind.dn.clear();
        bind.cred = LdapBindCred::Simple(String::new());
        assert_eq!(validate_bind(&bind), Err(InappropriateAuthentication));
        bind.dn = "CN=person,dc=example".into();
        for value in ["", " ", "a\0b", "a\u{2029}"] {
            bind.cred = LdapBindCred::Simple(value.into());
            assert_eq!(validate_bind(&bind), Err(InappropriateAuthentication));
        }
        bind.cred = LdapBindCred::Unsupported;
        assert_eq!(
            validate_bind(&bind),
            Err(LdapResultCode::AuthMethodNotSupported)
        );
        bind.version = 2;
        assert_eq!(validate_bind(&bind), Err(ProtocolError));
    }

    #[test]
    fn bind_checks_all_dn_attributes_and_still_accepts_simple_addresses() {
        let bind = |dn: &str| {
            validate_bind(&LdapBindRequest {
                version: 3,
                dn: dn.into(),
                cred: LdapBindCred::Simple("x".into()),
            })
        };
        for name in [
            "Ada+tag@example.test",
            "Ada+tag=42@example.test",
            "UID=ada,ou=People",
            r"ou=Smith\, John,dc=example",
            r"uid=J\C3\B6rg",
            r"uid=literal\\E2\\80\\8B",
        ] {
            assert_eq!(bind(name), Ok(()));
        }
        for name in [
            "bad-dn",
            "uid=",
            "ou=People,dc=",
            r"uid=bad\00",
            r"uid=a\E2\80\8Bb",
            r"uid=a\F3\A0\80\81b",
            "uid=a\u{200b}b",
            "uid=a@example.test,broken",
        ] {
            assert_eq!(bind(name), Err(InappropriateAuthentication));
        }
    }

    #[test]
    fn no_anonymous_discovery_or_cross_tenant_search() -> Result<(), LdapResultCode> {
        let guard = SearchTimeoutGuard::new(7, POLICY)?;
        for base in ["", "dc=example"] {
            for scope in [
                LdapSearchScope::Base,
                LdapSearchScope::OneLevel,
                LdapSearchScope::Subtree,
            ] {
                let mut req = LdapSearchRequest {
                    base: base.into(),
                    scope,
                    ..request()
                };
                for principal in [
                    None,
                    Some(SearchPrincipal { user_id: 0, ..USER }),
                    Some(SearchPrincipal {
                        tenant_id: 8,
                        ..USER
                    }),
                ] {
                    assert_eq!(
                        guard.admit(principal, &mut req).err(),
                        Some(InsufficentAccessRights)
                    );
                }
                if base.is_empty() && req.scope == LdapSearchScope::Subtree {
                    assert_eq!(
                        guard.admit(Some(USER), &mut req).err(),
                        Some(UnwillingToPerform)
                    );
                } else {
                    drop(guard.admit(Some(USER), &mut req)?);
                }
            }
        }
        let mut req = LdapSearchRequest {
            scope: LdapSearchScope::Children,
            ..request()
        };
        assert_eq!(
            guard.admit(Some(USER), &mut req).err(),
            Some(UnwillingToPerform)
        );
        Ok(())
    }

    #[test]
    fn clamps_independently_and_never_follows_aliases() -> Result<(), LdapResultCode> {
        use LdapDerefAliases::*;
        let guard = SearchTimeoutGuard::new(7, POLICY)?;
        for (size, time, aliases, expected) in [
            (0, 0, Never, (50, 10)),
            (1, 2, InSearching, (1, 2)),
            (50, 10, FindingBaseObj, (50, 10)),
            (i32::MAX, 3, Always, (50, 3)),
            (8, i32::MAX, Always, (8, 10)),
        ] {
            let mut req = LdapSearchRequest {
                sizelimit: size,
                timelimit: time,
                aliases,
                ..request()
            };
            let before = Instant::now();
            let permit = guard.admit(Some(USER), &mut req)?;
            let after = Instant::now();
            assert_eq!((req.sizelimit, req.timelimit), expected);
            assert_eq!(req.aliases, Never);
            let duration = Duration::from_secs(u64::try_from(expected.1).unwrap());
            assert!((before + duration..=after + duration).contains(&permit.deadline()));
        }
        for (sizelimit, timelimit) in [(-1, 0), (0, i32::MIN)] {
            let mut req = LdapSearchRequest {
                sizelimit,
                timelimit,
                ..request()
            };
            let original = req.clone();
            assert_eq!(guard.admit(Some(USER), &mut req).err(), Some(ProtocolError));
            assert_eq!(req, original);
        }
        Ok(())
    }

    #[test]
    fn tenant_slot_spans_binds_and_is_released_on_drop() -> Result<(), LdapResultCode> {
        let guard = SearchTimeoutGuard::new(7, POLICY)?;
        let other = SearchTimeoutGuard::new(8, POLICY)?;
        let mut active = guard.admit(Some(USER), &mut request())?;
        let second = Some(SearchPrincipal {
            user_id: 43,
            ..USER
        });
        let mut req = request();
        assert_eq!(guard.admit(second, &mut req).err(), Some(Busy));
        assert_eq!(req, request());
        let _independent = other.admit(
            Some(SearchPrincipal {
                tenant_id: 8,
                ..USER
            }),
            &mut req,
        )?;
        active.deadline = Instant::now();
        assert_eq!(active.charge_entry(), Err(TimeLimitExceeded));
        // Do not recycle a slot until the timed-out operation actually stops.
        assert_eq!(guard.admit(second, &mut req).err(), Some(Busy));
        drop(active);
        req.sizelimit = 2;
        let mut next = guard.admit(second, &mut req)?;
        next.charge_entry()?;
        next.charge_entry()?;
        assert_eq!(next.charge_entry(), Err(SizeLimitExceeded));
        assert_eq!(next.charge_entry(), Err(SizeLimitExceeded));
        Ok(())
    }

    fn check_filter(filter: LdapFilter) -> Result<(), LdapResultCode> {
        let guard = SearchTimeoutGuard::new(7, POLICY)?;
        let mut req = LdapSearchRequest {
            filter,
            ..request()
        };
        drop(guard.admit(Some(USER), &mut req)?);
        Ok(())
    }

    #[test]
    fn bounds_whole_tree_including_negations_and_sibling_groups() {
        use LdapFilter::*;
        let leaf = Equality("cn".into(), "Ada".into());
        let mut deep = leaf.clone();
        for _ in 1..MAX_DEPTH {
            deep = Not(Box::new(deep));
        }
        assert_eq!(check_filter(deep.clone()), Ok(()));
        assert_eq!(check_filter(Not(Box::new(deep))), Err(AdminLimitExceeded));
        let branch = Or(vec![leaf.clone(); MAX_NODES - 3]);
        assert_eq!(
            check_filter(And(vec![branch.clone(), leaf.clone()])),
            Ok(())
        );
        assert_eq!(
            check_filter(And(vec![branch, Not(Box::new(leaf))])),
            Err(AdminLimitExceeded)
        );
        assert_eq!(check_filter(And(vec![])), Err(ProtocolError));
        assert_eq!(check_filter(Or(vec![])), Err(ProtocolError));
        assert_eq!(
            check_filter(Not(Box::new(LessOrEqual("cn".into(), "x".into())))),
            Err(InappropriateMatching)
        );
    }

    #[test]
    fn only_interior_substring_fragments_may_be_whitespace() {
        let substring = |first: &str, middle: &str, last: &str| {
            check_filter(LdapFilter::Substring(
                "cn".into(),
                LdapSubstringFilter {
                    initial: Some(first.into()),
                    any: vec![middle.into()],
                    final_: Some(last.into()),
                },
            ))
        };
        assert_eq!(substring("John", " ", "Smith"), Ok(()));
        for invalid in ["", "\t", "\n", "*", "\u{2028}", "\u{200b}"] {
            assert_eq!(substring("John", invalid, "Smith"), Err(ProtocolError));
        }
        assert_eq!(substring(" ", "x", "Smith"), Err(ProtocolError));
        assert_eq!(substring("John", "x", " "), Err(ProtocolError));
        assert_eq!(
            check_filter(LdapFilter::Equality("cn".into(), " ".into())),
            Err(ProtocolError)
        );
    }

    #[test]
    fn combines_substring_parts_and_wildcards_across_branches() {
        use LdapFilter::*;
        let substring = |parts| Substring("cn".into(), parts);
        let mut parts = LdapSubstringFilter {
            initial: Some("x".repeat(MAX_ASSERTION_BYTES - 2)),
            final_: Some("é".into()),
            ..Default::default()
        };
        assert_eq!(check_filter(substring(parts.clone())), Ok(()));
        parts.any.push("x".into());
        assert_eq!(check_filter(substring(parts)), Err(AdminLimitExceeded));
        assert_eq!(
            check_filter(substring(LdapSubstringFilter::default())),
            Err(ProtocolError)
        );
        let mut parts = LdapSubstringFilter {
            any: vec!["x".into(); MAX_WILDCARDS - 2],
            ..Default::default()
        };
        let presence = Present("mail".into());
        assert_eq!(
            check_filter(Or(vec![presence.clone(), substring(parts.clone())])),
            Ok(())
        );
        parts.any.push("x".into());
        assert_eq!(
            check_filter(Or(vec![presence, substring(parts)])),
            Err(AdminLimitExceeded)
        );
        assert_eq!(
            check_filter(Approx("cn".into(), "%".repeat(MAX_WILDCARDS + 1))),
            Err(AdminLimitExceeded)
        );
    }

    #[test]
    fn validates_text_and_projection_even_for_root_base_searches() -> Result<(), LdapResultCode> {
        let guard = SearchTimeoutGuard::new(7, POLICY)?;
        let mut req = LdapSearchRequest {
            scope: LdapSearchScope::Base,
            base: String::new(),
            attrs: vec!["*".into(), "+".into(), "1.1".into()],
            ..request()
        };
        drop(guard.admit(Some(USER), &mut req)?);
        req.attrs = vec!["cn".into(); MAX_REQUESTED_ATTRIBUTES + 1];
        assert_eq!(
            guard.admit(Some(USER), &mut req).err(),
            Some(AdminLimitExceeded)
        );
        req.attrs = vec!["mail\u{202e}".into()];
        assert_eq!(guard.admit(Some(USER), &mut req).err(), Some(ProtocolError));
        req.attrs.clear();
        for c in [
            '\0', '\n', '\u{85}', '\u{061c}', '\u{200f}', '\u{2028}', '\u{2029}', '\u{202e}',
            '\u{2066}', '\u{2069}',
        ] {
            req.filter = LdapFilter::Equality("cn".into(), format!("private-filter{c}"));
            let error = guard.admit(Some(USER), &mut req).err();
            assert_eq!(error, Some(ProtocolError));
            assert_eq!(format!("{error:?}"), "Some(ProtocolError)");
        }
        req.filter = request().filter;
        for base in [
            r"cn=private-dn\E2\80\AE",
            r"ou=a\E2\80\8B",
            "cn=private-dn\u{2028}",
            "bad-dn",
        ] {
            req.base = base.into();
            let error = guard.admit(Some(USER), &mut req).err();
            assert_eq!(error, Some(InvalidDNSyntax));
            assert_eq!(format!("{error:?}"), "Some(InvalidDNSyntax)");
        }
        Ok(())
    }
}
