//! MODIFY preflight for non-naming GAL profile fields. The listener remains
//! read-only. A writer must recheck authority, schema and the complete entry
//! in the write transaction. Never log the request or return a matched DN.
#![forbid(unsafe_code)]

use crate::address_list_eval::MAX_LITERAL_BYTES;
use crate::control_allowlist::MAX_OID_BYTES;
use crate::modify_dn_scope_guard::check_read_base;
use crate::sasl_ssf_floor_guard::{Tls, MIN_SENSITIVE_SSF};
use crate::schema_attr_validator::{MAX_ATTRIBUTES, MAX_TOTAL_VALUE_BYTES, MAX_VALUES};
use ldap3_proto::proto::{LdapModifyRequest, LdapModifyType, LdapPartialAttribute, LdapResultCode};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use std::collections::BTreeSet;
use LdapResultCode::{
    AdminLimitExceeded, ConfidentialityRequired, ConstraintViolation, InsufficentAccessRights,
    InvalidAttributeSyntax, InvalidDNSyntax, ObjectClassModsProhibited, OperationsError,
    UnwillingToPerform,
};

/// Authoritative pre-modification snapshot for the exact requested name.
/// Include every stored attribute once under its canonical descriptor, even
/// if hidden from searches. Never follow an alias or use a client projection.
pub struct Entry<'a> {
    pub tenant_id: i64,
    pub dn: &'a str,
    pub immutable_system: bool,
    pub attributes: &'a [LdapPartialAttribute],
}

pub struct SchemaAttrAclGuard<'a> {
    tenant_id: i64,
    base: &'a str,
    limits: Budget,
}

impl<'a> SchemaAttrAclGuard<'a> {
    /// Use the independently routed tenant and DC base. Both inclusive
    /// ceilings apply to the whole change list and the resulting entry.
    pub fn new(
        tenant_id: i64,
        base: &'a str,
        max_values: usize,
        max_total_value_bytes: usize,
    ) -> Result<Self, LdapResultCode> {
        if tenant_id <= 0
            || !(1..=MAX_VALUES).contains(&max_values)
            || !(1..=MAX_TOTAL_VALUE_BYTES).contains(&max_total_value_bytes)
            || check_read_base(base, base).is_err()
        {
            return Err(OperationsError);
        }
        Ok(Self {
            tenant_id,
            base,
            limits: Budget {
                attributes: MAX_ATTRIBUTES,
                values: max_values,
                bytes: max_total_value_bytes,
            },
        })
    }

    /// Supply the negotiated transport and current bind with its live admin
    /// principal. A successful preflight grants no directory capability.
    pub fn check_modify(
        &self,
        tls: Tls,
        caller: Option<(&UserPrincipal, &AdminPrincipal)>,
        request: &LdapModifyRequest,
        entry: &Entry<'_>,
    ) -> Result<(), LdapResultCode> {
        self.check(tls, request, entry, || {
            let (user, admin) = caller.ok_or(InsufficentAccessRights)?;
            let access = Access {
                user: (user.user().get(), user.generation().0),
                admin: (admin.actor().get(), admin.generation().0),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                domain: user.domain_id(),
                scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                assignments: admin.role_group_ids().len(),
                sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
            };
            access.require_direct_user(self.tenant_id, |permission, global| {
                if global {
                    admin.global_any(&[permission])
                } else {
                    admin.require_permission(permission).is_ok()
                }
            })
        })
    }

    fn check(
        &self,
        tls: Tls,
        request: &LdapModifyRequest,
        entry: &Entry<'_>,
        authorize: impl FnOnce() -> Result<(), LdapResultCode>,
    ) -> Result<(), LdapResultCode> {
        if !matches!(
            tls,
            Tls::Verified {
                ssf: MIN_SENSITIVE_SSF..=256
            }
        ) {
            return Err(ConfidentialityRequired);
        }
        authorize()?;
        if entry.tenant_id != self.tenant_id
            || entry.immutable_system
            || check_read_base(self.base, &request.dn).is_err()
            || entry.dn != request.dn
            || !entry.dn.split_once('=').is_some_and(|(key, _)| {
                key.eq_ignore_ascii_case("cn") || key.eq_ignore_ascii_case("uid")
            })
        {
            return Err(InsufficentAccessRights);
        }
        check_dn_text(entry.dn)?;
        self.check_changes(request, entry.attributes)
    }

    fn check_changes(
        &self,
        request: &LdapModifyRequest,
        current: &[LdapPartialAttribute],
    ) -> Result<(), LdapResultCode> {
        use LdapModifyType::{Add, Delete, Increment, Replace};
        if request.changes.is_empty() || current.is_empty() {
            return Err(ConstraintViolation);
        }
        if request.changes.len() > MAX_ATTRIBUTES || current.len() > MAX_ATTRIBUTES {
            return Err(AdminLimitExceeded);
        }
        let mut incoming = self.limits;
        let mut projected = self.limits;
        for (index, change) in request.changes.iter().enumerate() {
            let attr = &change.modification;
            let cardinality = writable_cardinality(&attr.atype)?;
            // One change per type prevents split single-value writes and
            // avoids guessing the result of ordered delete/add sequences.
            if request
                .changes
                .iter()
                .take(index)
                .any(|prior| prior.modification.atype.eq_ignore_ascii_case(&attr.atype))
            {
                return Err(ConstraintViolation);
            }
            match change.operation {
                Increment => return Err(UnwillingToPerform),
                Add if attr.vals.is_empty() => return Err(ConstraintViolation),
                _ => {}
            }
            incoming.charge(attr)?;
            if cardinality == Cardinality::Single && attr.vals.len() > 1 {
                return Err(ConstraintViolation);
            }
            for raw in &attr.vals {
                if raw.len() > MAX_LITERAL_BYTES {
                    return Err(AdminLimitExceeded);
                }
                let text = std::str::from_utf8(raw).map_err(|_| InvalidAttributeSyntax)?;
                if text.trim().is_empty() || text.chars().any(forbidden) {
                    return Err(InvalidAttributeSyntax);
                }
            }
            if change.operation != Delete && !attr.vals.is_empty() {
                projected.charge(attr)?;
            }
        }

        // Charge retained values too. Give credit only for full replacement
        // or removal, never for an unverified value-specific delete.
        let mut stored = Budget {
            attributes: MAX_ATTRIBUTES,
            values: MAX_VALUES,
            bytes: MAX_TOTAL_VALUE_BYTES,
        };
        for attr in current {
            if attr.atype.is_empty() || attr.atype.len() > MAX_OID_BYTES || attr.vals.is_empty() {
                return Err(OperationsError);
            }
            stored.charge(attr)?;
            if let Some(change) = request
                .changes
                .iter()
                .find(|change| change.modification.atype.eq_ignore_ascii_case(&attr.atype))
            {
                match change.operation {
                    Replace => continue,
                    Delete if change.modification.vals.is_empty() => continue,
                    Add => {
                        if writable_cardinality(&attr.atype)? == Cardinality::Single {
                            return Err(ConstraintViolation);
                        }
                        // Already counted the attribute itself in the change list.
                        projected.charge_values(attr)?;
                        continue;
                    }
                    _ => {}
                }
            }
            projected.charge(attr)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (i64, u64),
    admin: (i64, u64),
    direct: bool,
    domain: Option<i64>,
    scope: Option<i64>,
    unconfined: bool,
    assignments: usize,
    sod: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        has_grant: impl FnOnce(&str, bool) -> bool,
    ) -> Result<(), LdapResultCode> {
        if !self.direct
            || self.user != self.admin
            || self.user.0 <= 0
            || self.user.1 == 0
            || self.domain != Some(tenant)
            || self.scope.is_some_and(|scope| scope != tenant)
            || !self.unconfined
            || self.assignments == 0
            || self.sod.is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
            // Never combine a confined grant with a different unrestricted role.
            || !has_grant("identity.write", self.assignments > 1)
        {
            return Err(InsufficentAccessRights);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Budget {
    attributes: usize,
    values: usize,
    bytes: usize,
}

impl Budget {
    fn charge(&mut self, attr: &LdapPartialAttribute) -> Result<(), LdapResultCode> {
        self.attributes = self.attributes.checked_sub(1).ok_or(AdminLimitExceeded)?;
        self.charge_values(attr)
    }

    fn charge_values(&mut self, attr: &LdapPartialAttribute) -> Result<(), LdapResultCode> {
        self.values = self
            .values
            .checked_sub(attr.vals.len())
            .ok_or(AdminLimitExceeded)?;
        for raw in &attr.vals {
            self.bytes = self
                .bytes
                .checked_sub(raw.len())
                .ok_or(AdminLimitExceeded)?;
        }
        Ok(())
    }
}

#[derive(PartialEq)]
enum Cardinality {
    Single,
    Multiple,
}

/// Only literal descriptors are writable. This excludes operational fields,
/// aliases, options, secrets, membership links and routing attributes even
/// for global admins.
fn writable_cardinality(name: &str) -> Result<Cardinality, LdapResultCode> {
    if name.len() > MAX_OID_BYTES {
        return Err(AdminLimitExceeded);
    }
    // The published GAL schema has no writable auxiliary classes. Freeze
    // objectClass too, so its structural chain cannot be changed indirectly.
    if [
        "structuralObjectClass",
        "2.5.21.9",
        "objectClass",
        "2.5.4.0",
    ]
    .iter()
    .any(|key| name.eq_ignore_ascii_case(key))
    {
        return Err(ObjectClassModsProhibited);
    }
    if name.eq_ignore_ascii_case("displayName") || name.eq_ignore_ascii_case("department") {
        return Ok(Cardinality::Single);
    }
    if [
        "givenName",
        "title",
        "telephoneNumber",
        "physicalDeliveryOfficeName",
    ]
    .iter()
    .any(|key| name.eq_ignore_ascii_case(key))
    {
        return Ok(Cardinality::Multiple);
    }
    Err(InsufficentAccessRights)
}

// check_read_base already validated RFC 4514 escapes and bounded the DN.
// Check the extra forbidden code points after decoding hex octets once.
fn check_dn_text(dn: &str) -> Result<(), LdapResultCode> {
    let mut decoded = Vec::new();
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
        if let Some(high) = char::from(first).to_digit(16) {
            let low = bytes
                .next()
                .and_then(|b| char::from(b).to_digit(16))
                .ok_or(InvalidDNSyntax)?;
            decoded.push(u8::try_from((high << 4) | low).map_err(|_| InvalidDNSyntax)?);
        } else {
            decoded.push(first);
        }
    }
    if std::str::from_utf8(&decoded)
        .map_err(|_| InvalidDNSyntax)?
        .chars()
        .any(forbidden)
    {
        return Err(InvalidDNSyntax);
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
            | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
            | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3_proto::proto::{LdapModify, LdapModifyType::*};

    const BASE: &str = "dc=example,dc=test";
    const DN: &str = r"cn=Leaf\, One,ou=People,dc=example,dc=test";
    const TLS: Tls = Tls::Verified { ssf: 128 };
    const ADMIN: Access<'static> = Access {
        user: (42, 1),
        admin: (42, 1),
        direct: true,
        domain: Some(7),
        scope: Some(7),
        unconfined: true,
        assignments: 1,
        sod: None,
    };

    fn guard(values: usize, bytes: usize) -> SchemaAttrAclGuard<'static> {
        SchemaAttrAclGuard::new(7, BASE, values, bytes).unwrap()
    }

    fn attr(name: &str, values: &[&str]) -> LdapPartialAttribute {
        LdapPartialAttribute {
            atype: name.into(),
            vals: values.iter().map(|s| s.as_bytes().to_vec()).collect(),
        }
    }

    fn change(operation: LdapModifyType, name: &str, values: &[&str]) -> LdapModify {
        LdapModify {
            operation,
            modification: attr(name, values),
        }
    }

    fn entry(attributes: &[LdapPartialAttribute]) -> Entry<'_> {
        Entry {
            tenant_id: 7,
            dn: DN,
            immutable_system: false,
            attributes,
        }
    }

    fn run(
        guard: &SchemaAttrAclGuard<'_>,
        target: Entry<'_>,
        changes: Vec<LdapModify>,
    ) -> Result<(), LdapResultCode> {
        let request = LdapModifyRequest {
            dn: target.dn.into(),
            changes,
        };
        guard.check(TLS, &request, &target, || {
            ADMIN.require_direct_user(7, |permission, _| permission == "identity.write")
        })
    }

    fn check(changes: Vec<LdapModify>) -> Result<(), LdapResultCode> {
        run(
            &guard(MAX_VALUES, MAX_TOTAL_VALUE_BYTES),
            entry(&[attr("cn", &["Leaf"])]),
            changes,
        )
    }

    #[test]
    fn tls_bind_and_target_precede_schema_inspection() {
        let policy = guard(2, 24);
        let request = LdapModifyRequest {
            dn: DN.into(),
            changes: vec![change(Delete, "objectClass", &[])],
        };
        let target = entry(&[]);
        for tls in [
            Tls::Absent,
            Tls::Unverified,
            Tls::Verified { ssf: 127 },
            Tls::Verified { ssf: 257 },
        ] {
            assert_eq!(
                policy.check_modify(tls, None, &request, &target),
                Err(ConfidentialityRequired)
            );
        }
        assert_eq!(
            policy.check_modify(TLS, None, &request, &target),
            Err(InsufficentAccessRights)
        );
        for denied in [
            Entry {
                tenant_id: 8,
                ..target
            },
            Entry {
                immutable_system: true,
                ..target
            },
            Entry {
                dn: "cn=Other,ou=People,dc=example,dc=test",
                ..target
            },
        ] {
            assert_eq!(
                policy.check(TLS, &request, &denied, || Ok(())),
                Err(InsufficentAccessRights)
            );
        }
        for dn in [
            BASE,
            "ou=People,dc=example,dc=test",
            "cn=x,ou=People,dc=other,dc=test",
            r"cn=x\,ou=People,dc=example,dc=test",
            "cn=x,ou=Private,dc=example,dc=test",
        ] {
            assert_eq!(
                run(&policy, Entry { dn, ..target }, request.changes.clone()),
                Err(InsufficentAccessRights)
            );
        }
    }

    #[test]
    fn actor_and_scope_must_match_before_permission_lookup() {
        for invalid in [
            Access {
                direct: false,
                ..ADMIN
            },
            Access {
                user: (0, 1),
                admin: (0, 1),
                ..ADMIN
            },
            Access {
                user: (42, 0),
                admin: (42, 0),
                ..ADMIN
            },
            Access {
                admin: (41, 1),
                ..ADMIN
            },
            Access {
                admin: (42, 2),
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
                invalid.require_direct_user(7, |_, _| panic!("unexpected grant check")),
                Err(InsufficentAccessRights)
            );
        }
    }

    #[test]
    fn requires_exact_grant_and_security_class_without_combining_roles() {
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            let access = Access {
                sod: Some(&classes),
                ..ADMIN
            };
            assert_eq!(
                access.require_direct_user(7, |_, _| true),
                Err(InsufficentAccessRights)
            );
        }
        let classes = BTreeSet::from(["security".into()]);
        let access = Access {
            sod: Some(&classes),
            ..ADMIN
        };
        assert_eq!(
            access.require_direct_user(7, |p, _| p == "identity.read"),
            Err(InsufficentAccessRights)
        );
        assert_eq!(
            access.require_direct_user(7, |p, global| !global && p == "identity.write"),
            Ok(())
        );
        let mixed = Access {
            assignments: 2,
            ..access
        };
        assert_eq!(
            mixed.require_direct_user(7, |_, global| !global),
            Err(InsufficentAccessRights)
        );
        assert_eq!(
            mixed.require_direct_user(7, |p, global| global && p == "identity.write"),
            Ok(())
        );
    }

    #[test]
    fn denies_operational_attributes_for_every_operation_even_after_valid_changes() {
        for name in [
            "entryUUID",
            "ENTRYdn",
            "memberOf",
            "mEmBeRoF;binary",
            "pwdChangedTime",
            "createTimestamp",
            "modifyTimestamp",
            "creatorsName",
            "modifiersName",
            "subschemaSubentry",
            "hasSubordinates",
            "objectGUID",
            "objectSid",
            "userPassword",
            "1.3.6.1.1.16.4",
            "1.2.840.113556.1.2.102",
            "2.5.18.1",
            "2.5.18.2",
            "title;lang-en",
            "title ",
            "title\0",
            "unknown",
            "",
        ] {
            for op in [Add, Delete, Replace, Increment] {
                assert_eq!(
                    check(vec![
                        change(Add, "title", &["ok"]),
                        change(op, name, &["1"])
                    ]),
                    Err(InsufficentAccessRights)
                );
            }
            assert_eq!(
                check(vec![change(Delete, name, &[])]),
                Err(InsufficentAccessRights)
            );
        }
    }

    #[test]
    fn freezes_structural_type_and_object_class_chain() {
        for name in [
            "sTructuralObjectCLASS",
            "2.5.21.9",
            "objectClass",
            "2.5.4.0",
        ] {
            for op in [Add, Delete, Replace, Increment] {
                assert_eq!(
                    check(vec![change(op, name, &["groupOfNames"])]),
                    Err(ObjectClassModsProhibited)
                );
            }
            assert_eq!(
                check(vec![
                    change(Delete, name, &[]),
                    change(Add, name, &["person"])
                ]),
                Err(ObjectClassModsProhibited)
            );
        }
        assert!(check(vec![change(Replace, "objectClass;binary", &[])]).is_err());
    }

    #[test]
    fn accepts_text_changes_and_refuses_ambiguous_cardinality() {
        let stored = [attr("department", &["Old"]), attr("title", &["One"])];
        let changes = || {
            vec![
                change(Replace, "DEPARTMENT", &["研发"]),
                change(Add, "title", &["Two", "Three"]),
                change(Add, "displayName", &["ليلى"]),
            ]
        };
        // The existing title survives Add alongside the four submitted values.
        assert_eq!(
            run(&guard(4, 64), entry(&stored), changes()),
            Err(AdminLimitExceeded)
        );
        assert_eq!(run(&guard(5, 64), entry(&stored), changes()), Ok(()));
        for op in [Delete, Replace] {
            assert_eq!(
                run(
                    &guard(1, 3),
                    entry(&stored),
                    vec![change(op, "department", &[])]
                ),
                Ok(())
            );
        }
        assert_eq!(
            run(
                &guard(4, 64),
                entry(&stored),
                vec![change(Add, "Department", &["New"])]
            ),
            Err(ConstraintViolation)
        );
        for changes in [
            vec![],
            vec![change(Add, "title", &[])],
            vec![change(Replace, "displayName", &["a", "b"])],
            vec![
                change(Replace, "title", &["a"]),
                change(Add, "TITLE", &["b"]),
            ],
        ] {
            assert_eq!(check(changes), Err(ConstraintViolation));
        }
        assert_eq!(
            check(vec![change(Increment, "title", &["1"])]),
            Err(UnwillingToPerform)
        );
    }

    #[test]
    fn rejects_invalid_policy_instead_of_clamping() {
        for (values, bytes) in [
            (0, 1),
            (1, 0),
            (MAX_VALUES + 1, 1),
            (1, MAX_TOTAL_VALUE_BYTES + 1),
            (usize::MAX, usize::MAX),
        ] {
            assert!(matches!(
                SchemaAttrAclGuard::new(7, BASE, values, bytes),
                Err(OperationsError)
            ));
        }
        assert!(SchemaAttrAclGuard::new(0, BASE, 1, 1).is_err());
        assert!(SchemaAttrAclGuard::new(7, "", 1, 1).is_err());
    }

    #[test]
    fn charges_every_raw_value_and_retained_attribute_in_utf8_bytes() {
        let stored = [attr("entryUUID", &["id"]), attr("title", &["old"])];
        let replace = || {
            vec![
                change(Replace, "TITLE", &["é", "é"]),
                change(Add, "department", &["a"]),
            ]
        };
        assert_eq!(run(&guard(4, 7), entry(&stored), replace()), Ok(()));
        for policy in [guard(3, 7), guard(4, 6)] {
            assert_eq!(
                run(&policy, entry(&stored), replace()),
                Err(AdminLimitExceeded)
            );
        }
        assert_eq!(
            run(
                &guard(3, 6),
                entry(&stored),
                vec![change(Add, "title", &["é"])]
            ),
            Err(AdminLimitExceeded)
        );
        for policy in [guard(2, 32), guard(8, 4)] {
            assert_eq!(
                run(
                    &policy,
                    entry(&stored),
                    vec![
                        change(Delete, "title", &["aa", "bb"]),
                        change(Delete, "givenName", &["c"])
                    ]
                ),
                Err(AdminLimitExceeded)
            );
        }
        assert_eq!(
            check(vec![change(Add, "title", &["x"; MAX_VALUES + 1])]),
            Err(AdminLimitExceeded)
        );
        assert_eq!(
            check(vec![change(Delete, "title", &[]); MAX_ATTRIBUTES + 1]),
            Err(AdminLimitExceeded)
        );
        let full = "x".repeat(MAX_LITERAL_BYTES);
        assert_eq!(check(vec![change(Add, "title", &[&full])]), Ok(()));
        assert_eq!(
            check(vec![change(Add, "title", &[&format!("{full}x")])]),
            Err(AdminLimitExceeded)
        );
    }

    #[test]
    fn errors_expose_only_result_codes() {
        let denied = check(vec![change(Replace, "entryUUID", &["private-value"])]);
        assert_eq!(format!("{denied:?}"), "Err(InsufficentAccessRights)");
        let invalid = check(vec![change(Add, "title", &["private-value\n"])]);
        assert_eq!(format!("{invalid:?}"), "Err(InvalidAttributeSyntax)");
    }

    #[test]
    fn rejects_controls_and_invisibles_even_in_later_values_and_escaped_dns() {
        let mut invalid = change(Add, "title", &["ok"]);
        invalid.modification.vals.push(vec![0xff]);
        assert_eq!(check(vec![invalid]), Err(InvalidAttributeSyntax));
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2060}',
            '\u{2069}',
            '\u{2800}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert_eq!(
                check(vec![change(Delete, "title", &["ok", &format!("a{c}b")])]),
                Err(InvalidAttributeSyntax)
            );
            assert!(check(vec![change(Add, &format!("title{c}"), &["ok"])]).is_err());
        }
        for leaf in ["x\u{115f}", r"x\E3\85\A4", r"x\EF\B8\8F", r"x\F3\A0\84\80"] {
            let dn = format!("cn={leaf},ou=People,{BASE}");
            assert_eq!(
                run(
                    &guard(8, 32),
                    Entry {
                        dn: &dn,
                        ..entry(&[attr("cn", &["x"])])
                    },
                    vec![change(Add, "title", &["ok"])]
                ),
                Err(InvalidDNSyntax)
            );
        }
    }
}
