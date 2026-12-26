//! Scope checks for a read-only GAL. Supply the authenticated tenant's configured
//! DC base independently of the request. A valid read base still requires the
//! usual directory visibility checks. This module does not install a listener.
#![forbid(unsafe_code)]

use crate::dn_depth_guard::{validate_dn, MAX_DN_BYTES};
use ScopeError::{InvalidDn, InvalidTenantBase, OutOfScope};

/// Only the naming fields matter. Neither attributes nor deleteOldRDN can
/// authorize a write. Deliberately omit Debug on DN-bearing inputs.
#[derive(Clone, Copy)]
pub enum Mutation<'a> {
    Add(&'a str),
    Delete(&'a str),
    Modify(&'a str),
    ModifyDn {
        dn: &'a str,
        new_rdn: &'a str,
        new_superior: Option<&'a str>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopeError {
    InvalidTenantBase,
    InvalidDn,
    /// Includes foreign naming contexts and all non-public containers.
    OutOfScope,
}

/// Internal classification only. Keep the same UnwillingToPerform response
/// and empty matched DN for every write, regardless of the reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    ReadOnly,
    Rejected(ScopeError),
}

/// No successful outcome exists, even for an in-scope rename or no-op.
#[must_use]
pub fn refuse_mutation(tenant_base: &str, mutation: Mutation<'_>) -> Refusal {
    match check_names(tenant_base, mutation) {
        Ok(()) => Refusal::ReadOnly,
        Err(reason) => Refusal::Rejected(reason),
    }
}

/// Accept the exact domain, its four public OUs, and their CN or UID leaves.
/// Root DSE discovery and deeper department trees are outside this profile.
pub fn check_read_base(tenant_base: &str, base_dn: &str) -> Result<(), ScopeError> {
    validate_tenant_base(tenant_base)?;
    parse(base_dn)?.check_scope(tenant_base)
}

fn check_names(tenant_base: &str, mutation: Mutation<'_>) -> Result<(), ScopeError> {
    let (dn, new_rdn, new_superior) = match mutation {
        Mutation::Add(dn) | Mutation::Delete(dn) | Mutation::Modify(dn) => {
            return check_read_base(tenant_base, dn);
        }
        Mutation::ModifyDn {
            dn,
            new_rdn,
            new_superior,
        } => (dn, new_rdn, new_superior),
    };

    validate_tenant_base(tenant_base)?;
    let source = parse(dn)?;
    if parse(new_rdn)?.parent.is_some() {
        return Err(InvalidDn);
    }
    // Check every supplied name before classifying even a foreign source.
    let superior = new_superior.map(parse).transpose()?;
    let parent = new_superior.or(source.parent).ok_or(OutOfScope)?;
    let len = new_rdn
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(parent.len()))
        .filter(|&n| n <= MAX_DN_BYTES)
        .ok_or(InvalidDn)?;
    let mut destination = String::new();
    destination.try_reserve_exact(len).map_err(|_| InvalidDn)?;
    destination.push_str(new_rdn);
    destination.push(',');
    destination.push_str(parent);
    // The combined name must also fit the depth and escape budgets.
    let destination = parse(&destination)?;
    source.check_scope(tenant_base)?;
    if source.raw.eq_ignore_ascii_case(tenant_base) {
        return Err(OutOfScope);
    }
    if let Some(superior) = superior {
        superior.check_scope(tenant_base)?;
    }
    destination.check_scope(tenant_base)
}

// Match the listener's configured domain naming context, never a request
// suffix, empty root, OU, or multi-valued assertion.
fn validate_tenant_base(base: &str) -> Result<(), ScopeError> {
    validate_dn(base).map_err(|_| InvalidTenantBase)?;
    for component in base.split(',') {
        let (key, label) = component.split_once('=').ok_or(InvalidTenantBase)?;
        if !key.eq_ignore_ascii_case("dc")
            || !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(InvalidTenantBase);
        }
    }
    Ok(())
}

struct Dn<'a> {
    raw: &'a str,
    parent: Option<&'a str>,
}

impl Dn<'_> {
    fn check_scope(&self, base: &str) -> Result<(), ScopeError> {
        if self.raw.eq_ignore_ascii_case(base) || public_branch(self.raw, base) {
            return Ok(());
        }
        let (key, _) = self.raw.split_once('=').ok_or(InvalidDn)?;
        if (key.eq_ignore_ascii_case("cn") || key.eq_ignore_ascii_case("uid"))
            && self
                .parent
                .is_some_and(|parent| public_branch(parent, base))
        {
            return Ok(());
        }
        Err(OutOfScope)
    }
}

// Only literal, single-valued public containers can match. Never infer a
// branch from a substring, a shared domain suffix or a privileged-name list.
fn public_branch(dn: &str, base: &str) -> bool {
    dn.split_once(',').is_some_and(|(rdn, parent)| {
        parent.eq_ignore_ascii_case(base)
            && ["ou=People", "ou=Groups", "ou=Contacts", "ou=Resources"]
                .iter()
                .any(|branch| rdn.eq_ignore_ascii_case(branch))
    })
}

// The shared validator checks RFC 4514 syntax, per-assertion UTF-8 and all
// structural limits. Track the first real boundary while decoding escapes
// for the additional invisible-character checks. Never reparse decoded data.
fn parse(dn: &str) -> Result<Dn<'_>, ScopeError> {
    validate_dn(dn).map_err(|_| InvalidDn)?;
    let mut decoded = Vec::new();
    decoded.try_reserve_exact(dn.len()).map_err(|_| InvalidDn)?;
    let mut input = dn.chars();
    let mut parent = None;
    while let Some(c) = input.next() {
        match c {
            '+' => return Err(InvalidDn),
            ',' if parent.is_none() => {
                parent = Some(input.as_str());
                decoded.push(b',');
            }
            '\\' => {
                let first = input.next().ok_or(InvalidDn)?;
                if let Some(high) = first.to_digit(16) {
                    let low = input
                        .next()
                        .ok_or(InvalidDn)?
                        .to_digit(16)
                        .ok_or(InvalidDn)?;
                    decoded.push(u8::try_from((high << 4) | low).map_err(|_| InvalidDn)?);
                } else {
                    decoded.push(u8::try_from(first).map_err(|_| InvalidDn)?);
                }
            }
            _ => decoded.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    if std::str::from_utf8(&decoded)
        .map_err(|_| InvalidDn)?
        .chars()
        .any(|c| {
            matches!(
                c,
                '\u{00ad}' | '\u{034f}' | '\u{180e}' | '\u{200b}'..='\u{200d}'
                    | '\u{2060}'..='\u{2065}' | '\u{e0000}'..='\u{e007f}'
            )
        })
    {
        return Err(InvalidDn);
    }
    Ok(Dn { raw: dn, parent })
}

#[cfg(test)]
mod tests {
    use super::{Mutation::*, Refusal::*, *};
    use crate::dn_depth_guard::{MAX_ESCAPES, MAX_RDNS};

    const BASE: &str = "dc=example,dc=test";
    const PERSON: &str = "cn=Ada,ou=People,dc=example,dc=test";
    const FOREIGN: &str = "ou=People,dc=other,dc=test";
    const PRIVATE: &str = "ou=Domain Controllers,dc=example,dc=test";

    fn rename(dn: &str, new_rdn: &str, new_superior: Option<&str>) -> Refusal {
        refuse_mutation(
            BASE,
            ModifyDn {
                dn,
                new_rdn,
                new_superior,
            },
        )
    }

    #[test]
    fn every_write_is_refused_including_no_ops_and_moves() {
        for write in [Add(PERSON), Modify(PERSON), Delete(PERSON)] {
            assert_eq!(refuse_mutation(BASE, write), ReadOnly);
        }
        assert_eq!(rename(PERSON, "cn=Ada", None), ReadOnly);
        assert_eq!(
            rename(PERSON, "cn=New", Some("ou=Contacts,DC=Example,DC=test")),
            ReadOnly
        );
        assert_eq!(
            rename("ou=Groups,dc=example,dc=test", "ou=People", Some(BASE)),
            ReadOnly
        );
    }

    #[test]
    fn reads_require_the_configured_domain_and_a_public_path() {
        assert_eq!(check_read_base(BASE, "DC=Example,dc=TEST"), Ok(()));
        for ou in ["PEOPLE", "groups", "Contacts", "resources"] {
            let branch = format!("OU={ou},{BASE}");
            assert_eq!(check_read_base(BASE, &branch), Ok(()));
            assert_eq!(check_read_base(BASE, &format!("uid=user,{branch}")), Ok(()));
        }
        for dn in [
            FOREIGN,
            PRIVATE,
            "dc=test",
            "dc=child,dc=example,dc=test",
            "ou=People,dc=example,dc=test,dc=other",
            "ou=People,dc=notexample,dc=test",
            "ou=People,dc=child,dc=example,dc=test",
            "cn=Configuration,dc=example,dc=test",
            "ou=PeopleBackup,dc=example,dc=test",
            "ou=People,ou=Admins,dc=example,dc=test",
            "cn=A,ou=ADmins,ou=People,dc=example,dc=test",
            r"ou=\41dministrators,dc=example,dc=test",
            "2.5.4.11=System,dc=example,dc=test",
            r"cn=A\,ou=People,dc=example,dc=test",
            r"cn=A\2cou=People,dc=example,dc=test",
        ] {
            assert_eq!(check_read_base(BASE, dn), Err(OutOfScope));
            for write in [Add(dn), Modify(dn), Delete(dn)] {
                assert_eq!(refuse_mutation(BASE, write), Rejected(OutOfScope));
            }
            assert_eq!(rename(dn, "cn=A", None), Rejected(OutOfScope));
            assert_eq!(rename(PERSON, "cn=A", Some(dn)), Rejected(OutOfScope));
        }
    }

    #[test]
    fn both_explicit_and_inherited_destinations_are_confined() {
        for rdn in [
            "ou=Admins",
            "ou=Domain Controllers",
            r"ou=\53ystem",
            "dc=other",
        ] {
            assert_eq!(rename(PERSON, rdn, None), Rejected(OutOfScope));
            assert_eq!(rename(PERSON, rdn, Some(BASE)), Rejected(OutOfScope));
        }
        assert_eq!(rename(PERSON, "cn=A", Some(PERSON)), Rejected(OutOfScope));
        assert_eq!(rename(BASE, "ou=People", Some(BASE)), Rejected(OutOfScope));
        assert_eq!(rename(PERSON, "cn=A", Some("")), Rejected(InvalidDn));
    }

    #[test]
    fn syntax_precedes_scope_and_read_only_classification() {
        for bad in [
            "",
            "cn=",
            "cn=#abc",
            "cn=x ",
            "cn=a+uid=b",
            "cn=a,",
            "x=a",
            r"cn=a\",
            r"cn=\ff",
            r"cn=\zz",
            r"cn=a\0",
        ] {
            for write in [Add(bad), Modify(bad), Delete(bad)] {
                assert_eq!(refuse_mutation(BASE, write), Rejected(InvalidDn));
            }
            assert_eq!(rename(bad, "cn=A", Some(PRIVATE)), Rejected(InvalidDn));
            assert_eq!(rename(FOREIGN, bad, None), Rejected(InvalidDn));
            assert_eq!(rename(PRIVATE, "cn=A", Some(bad)), Rejected(InvalidDn));
        }
        assert_eq!(
            rename(FOREIGN, "cn=A,ou=People", Some(BASE)),
            Rejected(InvalidDn)
        );
    }

    #[test]
    fn invalid_policy_is_never_a_wildcard() {
        for base in [
            "",
            "dc=",
            "dc=a,",
            "dc=-a",
            "dc=a-",
            "dc=a.b",
            "dc=*",
            "dc=a+dc=b",
            "dc=a\u{200b}",
            "ou=People,dc=test",
            "cn=A",
        ] {
            assert_eq!(check_read_base(base, PERSON), Err(InvalidTenantBase));
            assert_eq!(refuse_mutation(base, Add("")), Rejected(InvalidTenantBase));
        }
    }

    #[test]
    fn only_real_separators_change_the_parent() {
        for leaf in [
            r"CN=Smith\, Ada",
            r"uid=a\+b",
            r"cn=J\C3\B6rg\2C A",
            r"cn=A\\",
        ] {
            let dn = format!("{leaf},ou=People,{BASE}");
            assert_eq!(check_read_base(BASE, &dn), Ok(()));
            assert_eq!(rename(&dn, leaf, None), ReadOnly);
        }
    }

    #[test]
    fn raw_and_escaped_unsafe_characters_fail_in_every_field() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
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
                let rdn = format!("cn=A{value}B");
                let dn = format!("{rdn},ou=People,{BASE}");
                assert_eq!(check_read_base(BASE, &dn), Err(InvalidDn));
                assert_eq!(rename(&dn, "cn=A", None), Rejected(InvalidDn));
                assert_eq!(rename(PERSON, &rdn, None), Rejected(InvalidDn));
                assert_eq!(rename(PERSON, "cn=A", Some(&dn)), Rejected(InvalidDn));
            }
        }
    }

    #[test]
    fn composed_destination_obeys_all_dn_budgets() {
        let suffix = format!(",ou=People,{BASE}");
        let width = MAX_DN_BYTES - suffix.len();
        let full = format!("{:x<width$}", "cn=");
        assert_eq!(rename(PERSON, &full, None), ReadOnly);
        assert_eq!(
            rename(PERSON, &format!("{full}x"), None),
            Rejected(InvalidDn)
        );
        let deep = ["ou=x"; MAX_RDNS].join(",");
        assert_eq!(rename(PERSON, "cn=A", Some(&deep)), Rejected(InvalidDn));
        let escaped = format!("cn={}", r"\41".repeat(MAX_ESCAPES));
        assert_eq!(
            rename(PERSON, &escaped, Some(r"ou=\41")),
            Rejected(InvalidDn)
        );
        let oversized = "x".repeat(MAX_DN_BYTES + 1);
        assert_eq!(check_read_base(BASE, &oversized), Err(InvalidDn));
    }

    #[test]
    fn diagnostics_do_not_contain_names() {
        assert_eq!(
            format!("{:?}", rename(PERSON, "cn=Private", Some(FOREIGN))),
            "Rejected(OutOfScope)"
        );
        assert_eq!(
            format!("{:?}", rename(PRIVATE, "cn=Private,", None)),
            "Rejected(InvalidDn)"
        );
        assert_eq!(
            format!("{:?}", check_read_base(PERSON, FOREIGN)),
            "Err(InvalidTenantBase)"
        );
    }
}
