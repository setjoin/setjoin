//! ModifyDN preflight only. The GAL listener remains read-only. A writer must
//! recheck authority, ancestry, immutable attributes and destination uniqueness
//! atomically with the move.
#![forbid(unsafe_code)]

use crate::dn_depth_guard::{validate_dn, DnError, MAX_DN_BYTES, MAX_RDNS};
use crate::modify_dn_scope_guard::check_read_base;
use ldap3_proto::proto::{LdapModifyDNRequest, LdapResultCode};
use setjoin_authz::address::equal_fold;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use std::collections::BTreeSet;
use LdapResultCode::{
    AdminLimitExceeded, EntryAlreadyExists, InsufficentAccessRights, InvalidDNSyntax, LoopDetect,
    NotALlowedOnRDN, UnwillingToPerform,
};

/// Encoded bytes, including the attribute type and '='.
pub const MAX_RDN_BYTES: usize = 256;

/// Only passed to the directory after ACL, syntax and scope checks.
pub struct Names<'a> {
    pub tenant_id: i64,
    pub source: &'a str,
    pub parent: &'a str,
    pub destination: &'a str,
}

/// One authoritative snapshot for the exact names supplied to the lookup.
/// Resolve ancestry and occupancy with directory matching rules, without
/// following aliases. Return None for missing objects or incomplete evidence.
#[derive(Clone, Copy)]
pub struct DirectoryState {
    pub source_tenant_id: i64,
    pub parent_tenant_id: i64,
    pub immutable_system: bool,
    pub parent_in_source_subtree: bool,
    pub destination_exists: bool,
    /// Maximum additional depth and encoded prefix length (including commas)
    /// across descendants. Both are zero for a leaf.
    pub descendant_rdns: usize,
    pub descendant_bytes: usize,
}

/// Use the current bind and live RBAC principal, and the independently routed
/// tenant ID and DC naming context. Require tenant-wide identity.write, with
/// the security class when SoD is enabled. Even unrestricted admins stay in
/// their own tenant. Success grants no write capability.
pub fn check_modify_dn(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    tenant_id: i64,
    tenant_base: &str,
    request: &LdapModifyDNRequest,
    lookup: impl FnOnce(Names<'_>) -> Option<DirectoryState>,
) -> Result<(), LdapResultCode> {
    let access = Access {
        user: (user.user().get(), user.generation().0),
        admin: (admin.actor().get(), admin.generation().0),
        guest: user.is_guest(),
        impersonated: user.impersonator().is_some(),
        agent: user.agent_grant_id().is_some(),
        domain: user.domain_id(),
        scope: admin.enforced_domain_scope(),
        unconfined: admin.is_unconfined(),
        assignments: admin.role_group_ids().len(),
        sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
    };
    access.authorize(tenant_id, |permission, require_global| {
        if require_global {
            admin.global_any(&[permission])
        } else {
            admin.require_permission(permission).is_ok()
        }
    })?;
    check_names(tenant_id, tenant_base, request, lookup)
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (i64, u64),
    admin: (i64, u64),
    guest: bool,
    impersonated: bool,
    agent: bool,
    domain: Option<i64>,
    scope: Option<i64>,
    unconfined: bool,
    assignments: usize,
    sod: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), LdapResultCode> {
        if self.guest
            || self.impersonated
            || self.agent
            || self.user != self.admin
            || self.user.0 <= 0
            || self.user.1 == 0
            || tenant <= 0
            || self.domain != Some(tenant)
            || self.scope.is_some_and(|id| id != tenant)
        {
            return Err(InsufficentAccessRights);
        }
        Ok(())
    }

    fn authorize(
        self,
        tenant: i64,
        has_grant: impl FnOnce(&str, bool) -> bool,
    ) -> Result<(), LdapResultCode> {
        self.require_direct_user(tenant)?;
        // With multiple assignments, only the global permission set proves
        // the grant itself is unrestricted. Never join unrelated role scopes.
        if !self.unconfined
            || self.assignments == 0
            || self
                .sod
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
            || !has_grant("identity.write", self.assignments > 1)
        {
            return Err(InsufficentAccessRights);
        }
        Ok(())
    }
}

fn check_names(
    tenant_id: i64,
    base: &str,
    request: &LdapModifyDNRequest,
    lookup: impl FnOnce(Names<'_>) -> Option<DirectoryState>,
) -> Result<(), LdapResultCode> {
    // Only reuse the GAL's DC policy here. A subtree can be deeper than
    // the listener's public search branches.
    check_read_base(base, base).map_err(|_| InsufficentAccessRights)?;
    let source = parse(&request.dn, base)?;
    let old_parent = source.parent.ok_or(InsufficentAccessRights)?;
    let parent = request.new_superior.as_deref().unwrap_or(old_parent);
    if request.newrdn.len() > MAX_RDN_BYTES {
        return Err(AdminLimitExceeded);
    }
    let len = request
        .newrdn
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(parent.len()))
        .filter(|&n| n <= MAX_DN_BYTES)
        .ok_or(AdminLimitExceeded)?;
    let mut destination = String::new();
    destination
        .try_reserve_exact(len)
        .map_err(|_| AdminLimitExceeded)?;
    destination.push_str(&request.newrdn);
    destination.push(',');
    destination.push_str(parent);
    let target = parse(&destination, base)?;
    // The inserted comma must be the first real boundary. This also rejects
    // a trailing backslash in newrdn that would absorb the separator.
    if target.parent != Some(parent) {
        return Err(InvalidDNSyntax);
    }
    if target.path.ends_with(&source.path) {
        return Err(if target.path.len() == source.path.len() {
            EntryAlreadyExists
        } else {
            LoopDetect
        });
    }
    let state = lookup(Names {
        tenant_id,
        source: &request.dn,
        parent,
        destination: &destination,
    })
    .ok_or(UnwillingToPerform)?;
    if state.source_tenant_id != tenant_id || state.parent_tenant_id != tenant_id {
        return Err(InsufficentAccessRights);
    }
    if target
        .depth
        .checked_add(state.descendant_rdns)
        .is_none_or(|n| n > MAX_RDNS)
        || len
            .checked_add(state.descendant_bytes)
            .is_none_or(|n| n > MAX_DN_BYTES)
    {
        return Err(AdminLimitExceeded);
    }
    if state.parent_in_source_subtree {
        return Err(LoopDetect);
    }
    if state.immutable_system {
        return Err(NotALlowedOnRDN);
    }
    if state.destination_exists {
        return Err(EntryAlreadyExists);
    }
    Ok(())
}

struct Dn<'a> {
    parent: Option<&'a str>,
    path: Vec<Rdn<'a>>,
    depth: usize,
}

struct Rdn<'a> {
    attr: &'a str,
    value: String,
}

impl PartialEq for Rdn<'_> {
    fn eq(&self, other: &Self) -> bool {
        let mut words = other.value.split_whitespace();
        self.attr.eq_ignore_ascii_case(other.attr)
            && self
                .value
                .split_whitespace()
                .all(|word| words.next().is_some_and(|rhs| equal_fold(word, rhs)))
            && words.next().is_none()
    }
}

// Stop only at a real component boundary with the entire configured DC
// suffix remaining. Extra DCs (including child domains), numeric aliases and
// multi-valued RDNs are outside this single-valued profile.
fn parse<'a>(mut dn: &'a str, base: &str) -> Result<Dn<'a>, LdapResultCode> {
    validate_dn(dn).map_err(|error| match error {
        DnError::TooLong
        | DnError::TooDeep
        | DnError::TooManyEscapes
        | DnError::TooManyAvas
        | DnError::AllocationFailed => AdminLimitExceeded,
        _ => InvalidDNSyntax,
    })?;
    let mut path = Vec::new();
    path.try_reserve_exact(MAX_RDNS)
        .map_err(|_| AdminLimitExceeded)?;
    let mut parent = None;
    while !dn.eq_ignore_ascii_case(base) {
        let (attr, rest) = dn.split_once('=').ok_or(InvalidDNSyntax)?;
        if !["cn", "ou", "uid"]
            .iter()
            .any(|key| attr.eq_ignore_ascii_case(key))
        {
            return Err(InsufficentAccessRights);
        }
        let mut input = rest.chars();
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(MAX_RDN_BYTES)
            .map_err(|_| AdminLimitExceeded)?;
        loop {
            let ch = input.next().ok_or(InsufficentAccessRights)?;
            if ch == ',' {
                break;
            }
            if ch == '+' {
                return Err(InvalidDNSyntax);
            }
            let mut utf8 = [0; 4];
            let escaped;
            let chunk = if ch == '\\' {
                let first = input.next().ok_or(InvalidDNSyntax)?;
                let octet = if let Some(high) = first.to_digit(16) {
                    let low = input
                        .next()
                        .and_then(|c| c.to_digit(16))
                        .ok_or(InvalidDNSyntax)?;
                    u8::try_from((high << 4) | low)
                } else {
                    u8::try_from(u32::from(first))
                };
                escaped = octet.map_err(|_| InvalidDNSyntax)?;
                std::slice::from_ref(&escaped)
            } else {
                ch.encode_utf8(&mut utf8).as_bytes()
            };
            if dn
                .len()
                .checked_sub(input.as_str().len())
                .is_none_or(|n| n > MAX_RDN_BYTES)
            {
                return Err(AdminLimitExceeded);
            }
            bytes.extend_from_slice(chunk);
        }
        let value = String::from_utf8(bytes).map_err(|_| InvalidDNSyntax)?;
        // validate_dn has already rejected controls, bidi and line separators.
        if value.chars().any(|c| {
            matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{180e}' | '\u{200b}'..='\u{200d}'
                | '\u{2060}'..='\u{2065}' | '\u{e0000}'..='\u{e007f}'
            )
        }) {
            return Err(InvalidDNSyntax);
        }
        dn = input.as_str();
        parent.get_or_insert(dn);
        path.push(Rdn { attr, value });
    }
    let depth = path
        .len()
        .checked_add(base.split(',').count())
        .ok_or(AdminLimitExceeded)?;
    Ok(Dn {
        parent,
        path,
        depth,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "dc=example,dc=test";
    const TEAM: &str = "ou=Team,dc=example,dc=test";
    const USER: &str = r"cn=Smith\, Ada,ou=Team,dc=example,dc=test";
    const ADMIN: Access<'static> = Access {
        user: (42, 3),
        admin: (42, 3),
        guest: false,
        impersonated: false,
        agent: false,
        domain: Some(7),
        scope: Some(7),
        unconfined: true,
        assignments: 1,
        sod: None,
    };
    const CLEAR: DirectoryState = DirectoryState {
        source_tenant_id: 7,
        parent_tenant_id: 7,
        immutable_system: false,
        parent_in_source_subtree: false,
        destination_exists: false,
        descendant_rdns: 0,
        descendant_bytes: 0,
    };

    fn rename(dn: &str, rdn: &str, parent: Option<&str>) -> LdapModifyDNRequest {
        LdapModifyDNRequest {
            dn: dn.into(),
            newrdn: rdn.into(),
            new_superior: parent.map(str::to_owned),
            deleteoldrdn: true,
        }
    }

    fn no_lookup(_: Names<'_>) -> Option<DirectoryState> {
        panic!("unexpected directory lookup")
    }

    #[test]
    fn direct_current_same_tenant_admin_before_permission_or_names() {
        for access in [
            Access {
                guest: true,
                ..ADMIN
            },
            Access {
                agent: true,
                ..ADMIN
            },
            Access {
                impersonated: true,
                ..ADMIN
            },
            Access {
                admin: (43, 3),
                ..ADMIN
            },
            Access {
                admin: (42, 2),
                ..ADMIN
            },
            Access {
                user: (42, 0),
                admin: (42, 0),
                ..ADMIN
            },
            Access {
                domain: None,
                ..ADMIN
            },
            Access {
                domain: Some(8),
                ..ADMIN
            },
            Access {
                scope: Some(8),
                ..ADMIN
            },
            Access {
                unconfined: false,
                ..ADMIN
            },
            Access {
                assignments: 0,
                ..ADMIN
            },
        ] {
            assert_eq!(
                access.authorize(7, |_, _| panic!("grant probed")),
                Err(InsufficentAccessRights)
            );
        }
        for tenant in [-1, 0, 8] {
            assert_eq!(
                ADMIN.authorize(tenant, |_, _| true),
                Err(InsufficentAccessRights)
            );
        }
    }

    #[test]
    fn only_identity_write_under_the_security_class_and_correct_scope() {
        for classes in [
            vec![],
            vec!["audit"],
            vec!["security", "system"],
            vec!["security"],
        ] {
            let classes = classes
                .into_iter()
                .map(str::to_owned)
                .collect::<BTreeSet<_>>();
            let access = Access {
                sod: Some(&classes),
                ..ADMIN
            };
            assert_eq!(
                access
                    .authorize(7, |p, global| p == "identity.write" && !global)
                    .is_ok(),
                classes.len() == 1 && classes.contains("security")
            );
        }
        assert_eq!(
            ADMIN.authorize(7, |p, _| p == "users.read"),
            Err(InsufficentAccessRights)
        );
        let mixed = Access {
            assignments: 2,
            ..ADMIN
        };
        assert_eq!(
            mixed.authorize(7, |_, global| !global),
            Err(InsufficentAccessRights)
        );
        assert_eq!(
            mixed.authorize(7, |p, global| global && p == "identity.write"),
            Ok(())
        );
    }

    #[test]
    fn inherits_real_parent_or_moves_to_explicit_in_scope_parent() {
        let req = rename(USER, r"cn=A\+B", None);
        assert_eq!(
            check_names(7, BASE, &req, |names| {
                assert_eq!(names.tenant_id, 7);
                assert_eq!(names.source, USER);
                assert_eq!(names.parent, TEAM);
                assert_eq!(names.destination, format!(r"cn=A\+B,{TEAM}"));
                Some(CLEAR)
            }),
            Ok(())
        );
        let req = rename(TEAM, "ou=Sales", Some("ou=OtherTeam,DC=EXAMPLE,dc=test"));
        assert_eq!(check_names(7, BASE, &req, |_| Some(CLEAR)), Ok(()));
    }

    #[test]
    fn neither_an_admin_nor_a_shared_suffix_confers_foreign_scope() {
        for dn in [
            "ou=Team,dc=other,dc=test",
            "dc=test",
            "dc=child,dc=example,dc=test",
            "ou=x,dc=example,dc=test,dc=other",
            r"ou=x\,dc=example,dc=test",
            "0.9.2342.19200300.100.1.25=child,dc=example,dc=test",
        ] {
            for req in [
                rename(dn, "ou=x", Some(BASE)),
                rename(USER, "cn=x", Some(dn)),
            ] {
                assert_eq!(
                    check_names(7, BASE, &req, no_lookup),
                    Err(InsufficentAccessRights)
                );
            }
        }
        for base in ["", TEAM, "dc=*", "dc=a.b", "dc=-x"] {
            assert_eq!(
                check_names(7, base, &rename(USER, "cn=x", None), no_lookup),
                Err(InsufficentAccessRights)
            );
        }
        for req in [
            rename(BASE, "ou=x", Some(BASE)),
            rename(USER, "dc=x", Some(BASE)),
        ] {
            assert_eq!(
                check_names(7, BASE, &req, no_lookup),
                Err(InsufficentAccessRights)
            );
        }
    }

    #[test]
    fn self_descendant_and_equivalent_destinations_never_reach_lookup() {
        for parent in [
            TEAM,
            "ou=x,OU=TEAM,dc=Example,dc=test",
            r"ou=x,ou=\54eam,dc=example,dc=test",
        ] {
            assert_eq!(
                check_names(7, BASE, &rename(TEAM, "ou=New", Some(parent)), no_lookup),
                Err(LoopDetect)
            );
        }
        let same = rename(USER, r"CN=smith\2c  ada", None);
        assert_eq!(
            check_names(7, BASE, &same, no_lookup),
            Err(EntryAlreadyExists)
        );
        let sibling = rename(
            TEAM,
            "ou=New",
            Some(r"ou=Other\,ou=Team,dc=example,dc=test"),
        );
        assert_eq!(check_names(7, BASE, &sibling, |_| Some(CLEAR)), Ok(()));
    }

    #[test]
    fn missing_foreign_or_protected_directory_evidence_fails_closed() {
        let mut req = rename(USER, "cn=New", None);
        assert_eq!(
            check_names(7, BASE, &req, |_| None),
            Err(UnwillingToPerform)
        );
        for (state, code) in [
            (
                DirectoryState {
                    source_tenant_id: 8,
                    destination_exists: true,
                    ..CLEAR
                },
                InsufficentAccessRights,
            ),
            (
                DirectoryState {
                    parent_tenant_id: 8,
                    immutable_system: true,
                    ..CLEAR
                },
                InsufficentAccessRights,
            ),
            (
                DirectoryState {
                    parent_in_source_subtree: true,
                    ..CLEAR
                },
                LoopDetect,
            ),
            (
                DirectoryState {
                    destination_exists: true,
                    ..CLEAR
                },
                EntryAlreadyExists,
            ),
        ] {
            assert_eq!(check_names(7, BASE, &req, |_| Some(state)), Err(code));
        }
        let system = DirectoryState {
            immutable_system: true,
            ..CLEAR
        };
        assert_eq!(
            check_names(7, BASE, &req, |_| Some(system)),
            Err(NotALlowedOnRDN)
        );
        req.deleteoldrdn = false;
        assert_eq!(
            check_names(7, BASE, &req, |_| Some(system)),
            Err(NotALlowedOnRDN)
        );
    }

    #[test]
    fn malformed_or_invisible_names_are_rejected_before_lookup() {
        for bad in [
            "",
            "cn=",
            "cn=x+uid=y",
            r"cn=\ff",
            r"cn=x\",
            r"cn=x\09",
            "ou=x\n",
        ] {
            assert!(check_names(7, BASE, &rename(USER, bad, None), no_lookup).is_err());
        }
        for req in [
            rename(USER, "cn=x,ou=other", None),
            rename(USER, "cn=x", Some("")),
        ] {
            assert_eq!(check_names(7, BASE, &req, no_lookup), Err(InvalidDNSyntax));
        }
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{ad}',
            '\u{34f}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2067}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let escaped: String = c
                .encode_utf8(&mut [0; 4])
                .bytes()
                .map(|b| format!(r"\{b:02x}"))
                .collect();
            for value in [c.to_string(), escaped] {
                let rdn = format!("cn=a{value}b");
                let dn = format!("{rdn},{BASE}");
                for req in [
                    rename(&dn, "cn=y", None),
                    rename(USER, &rdn, None),
                    rename(USER, "cn=y", Some(&dn)),
                ] {
                    assert_eq!(check_names(7, BASE, &req, no_lookup), Err(InvalidDNSyntax));
                }
            }
        }
    }

    #[test]
    fn encoded_limits_cover_all_components_and_composed_destination() {
        let exact = format!("cn=x{}", "é".repeat((MAX_RDN_BYTES - 4) / 2));
        assert_eq!(exact.len(), MAX_RDN_BYTES);
        assert_eq!(
            check_names(7, BASE, &rename(USER, &exact, None), |_| Some(CLEAR)),
            Ok(())
        );
        let oversized = format!("{exact}x");
        let dn = format!("{oversized},{BASE}");
        for req in [
            rename(&dn, "cn=y", None),
            rename(USER, &oversized, None),
            rename(USER, "cn=y", Some(&dn)),
        ] {
            assert_eq!(
                check_names(7, BASE, &req, no_lookup),
                Err(AdminLimitExceeded)
            );
        }
        let deep = format!("{}{BASE}", "ou=x,".repeat(MAX_RDNS - 3));
        let full = rename(USER, "cn=y", Some(&deep));
        assert_eq!(check_names(7, BASE, &full, |_| Some(CLEAR)), Ok(()));
        let beyond = format!("ou=x,{deep}");
        assert_eq!(
            check_names(7, BASE, &rename(USER, "cn=y", Some(&beyond)), no_lookup),
            Err(AdminLimitExceeded)
        );
        let wide = format!("{}{BASE}", format!("{exact},").repeat(15));
        let width = MAX_DN_BYTES - wide.len() - 1;
        let at_limit = format!("{:x<width$}", "cn=");
        assert_eq!(
            check_names(7, BASE, &rename(USER, &at_limit, Some(&wide)), |_| Some(
                CLEAR
            )),
            Ok(())
        );
        assert_eq!(
            check_names(
                7,
                BASE,
                &rename(USER, &format!("{at_limit}x"), Some(&wide)),
                no_lookup
            ),
            Err(AdminLimitExceeded)
        );
        for state in [
            DirectoryState {
                descendant_rdns: 1,
                descendant_bytes: 5,
                ..CLEAR
            },
            DirectoryState {
                descendant_rdns: usize::MAX,
                ..CLEAR
            },
            DirectoryState {
                descendant_bytes: usize::MAX,
                ..CLEAR
            },
        ] {
            assert_eq!(
                check_names(7, BASE, &full, |_| Some(state)),
                Err(AdminLimitExceeded)
            );
        }
    }
}
