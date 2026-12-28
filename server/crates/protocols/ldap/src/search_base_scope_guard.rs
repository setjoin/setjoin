//! Search admission for the read-only GAL. Resolve the tenant domain and
//! permitted subtree from trusted policy, independently of the request.
//! Apply directory visibility and attribute grants separately. This module
//! does not install itself on the listener.
#![forbid(unsafe_code)]

use crate::dn_depth_guard::MAX_RDNS;
use crate::gal_filter::MAX_REQUESTED_ATTRIBUTES;
use crate::modify_dn_scope_guard::{check_read_base, ScopeError};
use crate::schema_attr_validator::validate_oid;
use crate::search_timeout_guard::SearchPrincipal;
use ldap3_proto::proto::{LdapDerefAliases, LdapFilter, LdapSearchRequest, LdapSearchScope};
use SearchError::*;

const CAPABILITIES: &[&str] = &[
    "supportedLDAPVersion",
    "supportedControl",
    "supportedExtension",
    "supportedFeatures",
    "supportedSASLMechanisms",
];

/// Internal categories only. Never return a matched DN or distinguish
/// inaccessible naming contexts by their existence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SearchError {
    InvalidPolicy,
    AccessDenied,
    InvalidDn,
    OutOfScope,
    UnsupportedScope,
    AliasDereferencing,
    InvalidAttributes,
    RootDseDenied,
}

/// The public GAL has three levels. Only classify a name after the shared
/// validator has checked the entire DN, including escaped separators.
#[derive(Clone, Copy)]
enum Base<'a> {
    Domain,
    Ou(&'a str),
    Leaf { dn: &'a str, ou: &'a str },
}

impl<'a> Base<'a> {
    fn parse(domain: &str, dn: &'a str) -> Result<Self, SearchError> {
        check_read_base(domain, dn).map_err(|error| match error {
            ScopeError::InvalidTenantBase => InvalidPolicy,
            ScopeError::InvalidDn => InvalidDn,
            ScopeError::OutOfScope => OutOfScope,
        })?;
        if dn.eq_ignore_ascii_case(domain) {
            return Ok(Self::Domain);
        }
        // Only the leaf may contain escapes. Read the validated literal OU
        // from the domain end so commas in a CN never affect its parent.
        let ou = dn
            .rsplit(',')
            .nth(domain.split(',').count())
            .ok_or(InvalidDn)?;
        let (key, _) = dn.split_once('=').ok_or(InvalidDn)?;
        if key.eq_ignore_ascii_case("ou") {
            Ok(Self::Ou(ou))
        } else if key.eq_ignore_ascii_case("cn") || key.eq_ignore_ascii_case("uid") {
            Ok(Self::Leaf { dn, ou })
        } else {
            Err(OutOfScope)
        }
    }

    // Both names have already passed check_read_base for the same domain.
    fn distance_to(self, candidate: Self) -> Option<usize> {
        match (self, candidate) {
            (Self::Domain, Self::Domain) => Some(0),
            (Self::Domain, Self::Ou(_)) => Some(1),
            (Self::Domain, Self::Leaf { .. }) => Some(2),
            // Compare the validated DN spelling with ASCII case folding only.
            // RFC 4514 permits multiple spellings, but this scope guard has no
            // schema matching rules. Fail closed on alternate escapes (\, vs
            // \2C) and non-ASCII case differences. Hex digit case may differ.
            (Self::Ou(a), Self::Ou(b)) | (Self::Leaf { dn: a, .. }, Self::Leaf { dn: b, .. }) => {
                a.eq_ignore_ascii_case(b).then_some(0)
            }
            (Self::Ou(a), Self::Leaf { ou, .. }) => a.eq_ignore_ascii_case(ou).then_some(1),
            _ => None,
        }
    }
}

pub struct SearchBaseScopeGuard<'a> {
    tenant_id: i64,
    domain: &'a str,
    root: Base<'a>,
}

/// Route RootDSE to a synthetic capability response containing only the
/// requested names. Never dispatch it to a directory search.
#[must_use]
pub enum SearchTarget<'a> {
    RootDse { attributes: &'a [String] },
    Directory(SearchWindow<'a>),
}

impl<'a> SearchBaseScopeGuard<'a> {
    /// Supply the configured DC naming context and either that same domain
    /// or one public OU as the authorized root. An empty root grants nothing.
    pub fn new(tenant_id: i64, domain: &'a str, root: &'a str) -> Result<Self, SearchError> {
        if tenant_id <= 0 {
            return Err(InvalidPolicy);
        }
        let root = Base::parse(domain, root).map_err(|_| InvalidPolicy)?;
        if matches!(root, Base::Leaf { .. }) {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            domain,
            root,
        })
    }

    /// References may be outside the requested window, but must remain under
    /// the authorized root and identify actual leaves.
    pub(super) fn contains_leaf(&self, tenant_id: i64, dn: &str) -> bool {
        tenant_id == self.tenant_id
            && matches!(Base::parse(self.domain, dn), Ok(leaf @ Base::Leaf { .. })
                if self.root.distance_to(leaf).is_some())
    }

    /// Use the current bound principal. Alias resolution could change the
    /// base or traverse another naming context after admission.
    pub fn admit<'r>(
        &'r self,
        principal: Option<SearchPrincipal>,
        request: &'r LdapSearchRequest,
    ) -> Result<SearchTarget<'r>, SearchError> {
        if !principal.is_some_and(|p| p.tenant_id == self.tenant_id && p.user_id > 0) {
            return Err(AccessDenied);
        }
        let base = if request.base.is_empty() {
            None
        } else {
            Some(Base::parse(self.domain, &request.base)?)
        };
        if request.aliases != LdapDerefAliases::Never {
            return Err(AliasDereferencing);
        }
        if request.attrs.len() > MAX_REQUESTED_ATTRIBUTES {
            return Err(InvalidAttributes);
        }
        let Some(base) = base else {
            return root_dse(request);
        };
        self.root.distance_to(base).ok_or(OutOfScope)?;
        let (min_depth, max_depth) = match (&request.scope, base) {
            (LdapSearchScope::Base, _) => (0, 0),
            (LdapSearchScope::OneLevel, Base::Domain | Base::Ou(_)) => (1, 1),
            (LdapSearchScope::Subtree, Base::Domain) => (0, 2),
            (LdapSearchScope::Subtree, Base::Ou(_)) => (0, 1),
            _ => return Err(UnsupportedScope),
        };
        // Only literal domain and OU bases can expand. Account for the
        // deepest possible result before dispatch, even on an empty tree.
        if max_depth > 0
            && request
                .base
                .split(',')
                .count()
                .checked_add(max_depth)
                .is_none_or(|depth| depth > MAX_RDNS)
        {
            return Err(UnsupportedScope);
        }
        for attr in &request.attrs {
            if attr != "*" && attr != "+" {
                validate_oid(attr).map_err(|_| InvalidAttributes)?;
            }
        }
        Ok(SearchTarget::Directory(SearchWindow {
            tenant_id: self.tenant_id,
            domain: self.domain,
            base,
            min_depth,
            max_depth,
        }))
    }
}

// An omitted projection or wildcard can request every user or operational
// attribute. Also prevent filter probes of otherwise hidden RootDSE fields.
fn root_dse(request: &LdapSearchRequest) -> Result<SearchTarget<'_>, SearchError> {
    if request.scope != LdapSearchScope::Base
        || !matches!(&request.filter, LdapFilter::Present(name) if name.eq_ignore_ascii_case("objectClass"))
        || request.attrs.is_empty()
        || !request.attrs.iter().all(|attr| {
            CAPABILITIES
                .iter()
                .any(|name| attr.eq_ignore_ascii_case(name))
        })
    {
        return Err(RootDseDenied);
    }
    Ok(SearchTarget::RootDse {
        attributes: &request.attrs,
    })
}

/// Check each authorized candidate before counting, paging or returning it.
/// Use the directory row's tenant ID and canonical DN, never request fields.
pub struct SearchWindow<'a> {
    tenant_id: i64,
    domain: &'a str,
    base: Base<'a>,
    min_depth: usize,
    max_depth: usize,
}

impl SearchWindow<'_> {
    pub fn contains(&self, tenant_id: i64, dn: &str) -> bool {
        self.contains_candidate(tenant_id, dn, false)
    }

    pub(super) fn contains_leaf(&self, tenant_id: i64, dn: &str) -> bool {
        self.contains_candidate(tenant_id, dn, true)
    }

    fn contains_candidate(&self, tenant_id: i64, dn: &str, leaf_only: bool) -> bool {
        tenant_id == self.tenant_id
            && Base::parse(self.domain, dn)
                .ok()
                .filter(|candidate| !leaf_only || matches!(candidate, Base::Leaf { .. }))
                .and_then(|candidate| self.base.distance_to(candidate))
                .is_some_and(|depth| (self.min_depth..=self.max_depth).contains(&depth))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dn_depth_guard::{MAX_DN_BYTES, MAX_ESCAPES};
    use LdapSearchScope::{Base as Object, Children, OneLevel, Subtree};

    const DOMAIN: &str = "dc=example,dc=test";
    const PEOPLE: &str = "ou=People,dc=example,dc=test";
    const GROUPS: &str = "ou=Groups,dc=example,dc=test";
    const PERSON: &str = r"cn=Smith\, Ada,ou=People,dc=example,dc=test";
    const FOREIGN: &str = "ou=People,dc=other,dc=test";
    const USER: SearchPrincipal = SearchPrincipal {
        tenant_id: 7,
        user_id: 12,
    };

    fn request(base: &str, scope: LdapSearchScope) -> LdapSearchRequest {
        LdapSearchRequest {
            base: base.into(),
            scope,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: LdapFilter::Present("objectClass".into()),
            attrs: vec!["supportedLDAPVersion".into()],
        }
    }

    #[test]
    fn invalid_policy_cannot_grant_discovery_or_directory_access() {
        for (tenant, domain, root) in [
            (0, DOMAIN, DOMAIN),
            (-1, DOMAIN, DOMAIN),
            (7, "", PEOPLE),
            (7, PEOPLE, PEOPLE),
            (7, "dc=*", "dc=*"),
            (7, "dc=a.b", "dc=a.b"),
            (7, "dc=-a", "dc=-a"),
            (7, DOMAIN, ""),
            (7, DOMAIN, FOREIGN),
            (7, DOMAIN, "dc=test"),
            (7, DOMAIN, "ou=People\u{200b},dc=example,dc=test"),
            (7, DOMAIN, PERSON),
        ] {
            assert_eq!(
                SearchBaseScopeGuard::new(tenant, domain, root).err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn require_current_tenant_and_no_alias_traversal() -> Result<(), SearchError> {
        let guard = SearchBaseScopeGuard::new(7, DOMAIN, DOMAIN)?;
        for mut req in [request("", Object), request(PEOPLE, Subtree)] {
            for principal in [
                None,
                Some(SearchPrincipal {
                    tenant_id: 8,
                    ..USER
                }),
                Some(SearchPrincipal { user_id: 0, ..USER }),
                Some(SearchPrincipal {
                    user_id: -1,
                    ..USER
                }),
            ] {
                assert_eq!(guard.admit(principal, &req).err(), Some(AccessDenied));
            }
            for aliases in [
                LdapDerefAliases::InSearching,
                LdapDerefAliases::FindingBaseObj,
                LdapDerefAliases::Always,
            ] {
                req.aliases = aliases;
                assert_eq!(
                    guard.admit(Some(USER), &req).err(),
                    Some(AliasDereferencing)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn discovery_requires_explicit_capabilities_and_a_presence_filter() -> Result<(), SearchError> {
        let guard = SearchBaseScopeGuard::new(7, DOMAIN, PEOPLE)?;
        let mut req = request("", Object);
        req.attrs = [
            "SUPPORTEDldapVERSION",
            "supportedSASLMechanisms",
            "supportedControl",
            "supportedExtension",
            "supportedFeatures",
        ]
        .map(String::from)
        .into();
        assert!(matches!(
            guard.admit(Some(USER), &req)?,
            SearchTarget::RootDse { attributes } if attributes == req.attrs
        ));
        for scope in [OneLevel, Subtree, Children] {
            req.scope = scope;
            assert_eq!(guard.admit(Some(USER), &req).err(), Some(RootDseDenied));
        }
        req.scope = Object;
        req.filter = LdapFilter::Present("namingContexts".into());
        assert_eq!(guard.admit(Some(USER), &req).err(), Some(RootDseDenied));
        req.filter = LdapFilter::Present("OBJECTCLASS".into());
        req.typesonly = true;
        for name in [
            "",
            "*",
            "+",
            "1.1",
            "objectClass",
            "namingContexts",
            "defaultNamingContext",
            "subschemaSubentry",
            "vendorVersion",
            "dnsHostName",
            "supportedControl;binary",
            "supportedControl ",
            "supportedControl\n",
            "supported\u{202e}Control",
        ] {
            req.attrs.push(name.into());
            assert_eq!(guard.admit(Some(USER), &req).err(), Some(RootDseDenied));
            req.attrs.pop();
        }
        req.attrs.clear();
        assert_eq!(guard.admit(Some(USER), &req).err(), Some(RootDseDenied));
        Ok(())
    }

    #[test]
    fn public_scopes_bound_every_candidate_before_paging() -> Result<(), SearchError> {
        let guard = SearchBaseScopeGuard::new(7, DOMAIN, "DC=EXAMPLE,dc=Test")?;
        for (base, scope, expected) in [
            (DOMAIN, Object, [true, false, false, false]),
            (DOMAIN, OneLevel, [false, true, true, false]),
            (DOMAIN, Subtree, [true, true, true, true]),
            (PEOPLE, Object, [false, true, false, false]),
            (PEOPLE, OneLevel, [false, false, false, true]),
            (PEOPLE, Subtree, [false, true, false, true]),
            (PERSON, Object, [false, false, false, true]),
        ] {
            let mut req = request(base, scope);
            req.attrs.clear();
            let SearchTarget::Directory(window) = guard.admit(Some(USER), &req)? else {
                return Err(RootDseDenied);
            };
            assert_eq!(
                [DOMAIN, PEOPLE, GROUPS, PERSON].map(|dn| window.contains(7, dn)),
                expected
            );
            assert!(!window.contains(8, base));
            for outside in ["", FOREIGN, "cn=a,", "ou=Hidden,dc=example,dc=test"] {
                assert!(!window.contains(7, outside));
            }
        }
        for scope in [OneLevel, Subtree, Children] {
            let req = request(PERSON, scope);
            assert_eq!(guard.admit(Some(USER), &req).err(), Some(UnsupportedScope));
        }
        for base in [DOMAIN, PEOPLE] {
            let req = request(base, Children);
            assert_eq!(guard.admit(Some(USER), &req).err(), Some(UnsupportedScope));
        }
        Ok(())
    }

    #[test]
    fn leaf_scope_folds_ascii_case_without_normalizing_escapes() -> Result<(), SearchError> {
        let guard = SearchBaseScopeGuard::new(7, DOMAIN, PEOPLE)?;
        let req = request(r"cn=René\2C Ada,ou=People,dc=example,dc=test", Object);
        let SearchTarget::Directory(window) = guard.admit(Some(USER), &req)? else {
            return Err(RootDseDenied);
        };
        assert!(window.contains(7, r"CN=RENé\2c ADA,OU=PEOPLE,DC=EXAMPLE,DC=TEST"));
        assert!(!window.contains(7, r"cn=René\, Ada,ou=People,dc=example,dc=test"));
        assert!(!window.contains(7, r"cn=RenÉ\2C Ada,ou=People,dc=example,dc=test"));
        Ok(())
    }

    #[test]
    fn scope_must_fit_the_remaining_dn_depth() -> Result<(), SearchError> {
        let domain = ["dc=a"; MAX_RDNS - 1].join(",");
        let guard = SearchBaseScopeGuard::new(7, &domain, &domain)?;
        let branch = format!("ou=Contacts,{domain}");
        assert!(guard.admit(Some(USER), &request(&domain, OneLevel)).is_ok());
        assert!(guard.admit(Some(USER), &request(&branch, Object)).is_ok());
        for req in [
            request(&domain, Subtree),
            request(&branch, OneLevel),
            request(&branch, Subtree),
        ] {
            assert_eq!(guard.admit(Some(USER), &req).err(), Some(UnsupportedScope));
        }

        let domain = ["dc=a"; MAX_RDNS - 2].join(",");
        let guard = SearchBaseScopeGuard::new(7, &domain, &domain)?;
        let req = request(&domain, Subtree);
        let SearchTarget::Directory(window) = guard.admit(Some(USER), &req)? else {
            return Err(RootDseDenied);
        };
        let leaf = format!(r"cn=A\,B,ou=Resources,{domain}");
        assert!(window.contains(7, &leaf));
        assert!(guard.admit(Some(USER), &request(&leaf, Object)).is_ok());
        Ok(())
    }

    #[test]
    fn restricted_root_blocks_ancestors_siblings_and_false_suffixes() -> Result<(), SearchError> {
        let guard = SearchBaseScopeGuard::new(7, DOMAIN, "OU=PEOPLE,DC=example,dc=TEST")?;
        let req = request(PEOPLE, Subtree);
        let SearchTarget::Directory(window) = guard.admit(Some(USER), &req)? else {
            return Err(RootDseDenied);
        };
        for dn in [
            PERSON,
            r"uid=A\+B,ou=People,dc=example,dc=test",
            r"cn=A\2C B,ou=People,dc=example,dc=test",
            r"cn=A\\,ou=People,dc=example,dc=test",
        ] {
            assert!(window.contains(7, dn));
            assert!(guard.admit(Some(USER), &request(dn, Object)).is_ok());
        }
        for dn in [
            DOMAIN,
            GROUPS,
            FOREIGN,
            "dc=test",
            "ou=People,dc=notexample,dc=test",
            "ou=People,dc=child,dc=example,dc=test",
            "ou=People,dc=example,dc=test,dc=other",
            "ou=PeopleBackup,dc=example,dc=test",
            "ou=People,ou=Groups,dc=example,dc=test",
            "ou=Admins,ou=People,dc=example,dc=test",
            r"cn=A\,ou=People,dc=example,dc=test",
            r"cn=A\2Cou=People,dc=example,dc=test",
            r"cn=A\,ou=People,ou=Groups,dc=example,dc=test",
        ] {
            assert!(!window.contains(7, dn));
            for scope in [Object, OneLevel, Subtree] {
                assert_eq!(
                    guard.admit(Some(USER), &request(dn, scope)).err(),
                    Some(OutOfScope)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_syntax_precedes_scope_and_attribute_classification() -> Result<(), SearchError> {
        let guard = SearchBaseScopeGuard::new(7, DOMAIN, PEOPLE)?;
        for bad in [
            " ",
            "cn=",
            "cn=x ",
            "ou=People,,dc=other",
            "cn=bad+uid=x",
            "cn=hidden,dc=other,",
            r"cn=x\",
            r"cn=\ff",
            r"cn=\0",
            "cn=#abcd",
        ] {
            let mut req = request(bad, Children);
            req.attrs = vec!["\t".into()];
            assert_eq!(guard.admit(Some(USER), &req).err(), Some(InvalidDn));
        }
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let escaped: String = c
                .encode_utf8(&mut [0; 4])
                .bytes()
                .map(|b| format!(r"\{b:02X}"))
                .collect();
            for value in [c.to_string(), escaped] {
                for parent in [PEOPLE, FOREIGN] {
                    let req = request(&format!("cn=a{value}b,{parent}"), Object);
                    assert_eq!(guard.admit(Some(USER), &req).err(), Some(InvalidDn));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn dn_and_projection_budgets_apply_before_admission() -> Result<(), SearchError> {
        let guard = SearchBaseScopeGuard::new(7, DOMAIN, DOMAIN)?;
        let fill = "x".repeat(MAX_DN_BYTES - PEOPLE.len() - "cn=,".len());
        let full = request(&format!("cn={fill},{PEOPLE}"), Object);
        assert!(guard.admit(Some(USER), &full).is_ok());
        for dn in [
            format!("cn={fill}x,{PEOPLE}"),
            format!("cn={},{PEOPLE}", r"\41".repeat(MAX_ESCAPES + 1)),
            ["ou=x"; MAX_RDNS + 1].join(","),
        ] {
            assert_eq!(
                guard.admit(Some(USER), &request(&dn, Object)).err(),
                Some(InvalidDn)
            );
        }
        for base in ["", PEOPLE] {
            let mut req = request(base, Object);
            req.attrs = vec!["supportedControl".into(); MAX_REQUESTED_ATTRIBUTES];
            assert!(guard.admit(Some(USER), &req).is_ok());
            req.attrs.push("supportedControl".into());
            assert_eq!(guard.admit(Some(USER), &req).err(), Some(InvalidAttributes));
        }
        let mut req = request(PEOPLE, Subtree);
        req.attrs = vec!["*".into(), "mail\u{200b}".into()];
        assert_eq!(guard.admit(Some(USER), &req).err(), Some(InvalidAttributes));
        Ok(())
    }

    #[test]
    fn diagnostics_retain_no_names() -> Result<(), SearchError> {
        let guard = SearchBaseScopeGuard::new(7, DOMAIN, DOMAIN)?;
        for (dn, expected) in [
            (FOREIGN, "Some(OutOfScope)"),
            ("cn=private,", "Some(InvalidDn)"),
            (PERSON, "Some(UnsupportedScope)"),
        ] {
            let req = request(dn, Subtree);
            let error = guard.admit(Some(USER), &req).err();
            assert_eq!(format!("{error:?}"), expected);
        }
        Ok(())
    }
}
