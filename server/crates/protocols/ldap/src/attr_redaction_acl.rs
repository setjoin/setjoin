//! Per-entry GAL read access for decoded searches. Supply the bound viewer,
//! directory-authorized candidates with public canonical DNs, and effective
//! grants from trusted policy. Apply this check before counting or paging.
//! The listener still owns base, scope, and aggregate search limits.
#![forbid(unsafe_code)]

pub use crate::abp_directory_engine::{GalEntry, Scope};
use crate::{
    abp_directory_engine::{AbpDirectoryEngine, TenantRow},
    ad_schema_map::{map_ad_attributes, AdAttributes},
    address_list_eval::MAX_LITERAL_BYTES,
    gal_filter::{self, GalObject, MAX_REQUESTED_ATTRIBUTES},
    vlv_sort_plan::MAX_DN_BYTES,
};
use ldap3_proto::proto::{
    LdapFilter, LdapPartialAttribute, LdapSearchRequest, LdapSearchResultEntry,
};

pub const MAX_ATTRIBUTES: usize = 128;
pub const MAX_VALUES: usize = 256;
pub const MAX_GROUPS: usize = 256;
const MAX_SELECTOR_BYTES: usize = 128;

/// An unset grant hides the entire attribute, including existence. Resolve
/// confidential fields independently of whether the entry has a value.
/// Private PII, notes, SIDs and policy metadata have no grant at all.
#[derive(Clone, Copy, Default)]
pub struct ReadGrants {
    pub mail: bool,
    pub proxy_addresses: bool,
    pub display_name: bool,
    pub cn: bool,
    pub department: bool,
    pub office: bool,
    pub title: bool,
    pub member_of: bool,
}

impl ReadGrants {
    fn allows(self, name: &str) -> bool {
        [
            ("mail", self.mail),
            ("proxyAddresses", self.proxy_addresses),
            ("displayName", self.display_name),
            ("cn", self.cn),
            ("department", self.department),
            ("office", self.office),
            ("title", self.title),
            ("memberOf", self.member_of),
        ]
        .into_iter()
        .any(|(attribute, granted)| granted && name.eq_ignore_ascii_case(attribute))
    }

    // Only called on a tree bounded by gal_filter. Check all operands before
    // matching. Treating a denied predicate as false would let NOT invert it.
    fn allows_filter(self, filter: &LdapFilter) -> bool {
        match filter {
            LdapFilter::And(children) | LdapFilter::Or(children) => {
                children.iter().all(|child| self.allows_filter(child))
            }
            LdapFilter::Not(child) => self.allows_filter(child),
            LdapFilter::Present(name)
            | LdapFilter::Equality(name, _)
            | LdapFilter::Substring(name, _) => self.allows(name),
            _ => false,
        }
    }

    fn readable_attributes(
        self,
        attributes: &[LdapPartialAttribute],
    ) -> Result<Vec<LdapPartialAttribute>, AclError> {
        if attributes.len() > MAX_ATTRIBUTES {
            return Err(AclError::InvalidEntry);
        }
        let mut remaining = MAX_VALUES;
        let mut readable = Vec::new();
        for attr in attributes {
            let name = &attr.atype;
            // A raw membership DN carries no tenant or ABP evidence.
            if !self.allows(name) || name.eq_ignore_ascii_case("memberOf") {
                continue;
            }
            remaining = remaining
                .checked_sub(attr.vals.len())
                .ok_or(AclError::InvalidEntry)?;
            let mut vals = Vec::new();
            for value in &attr.vals {
                if public_value(name, value)? {
                    vals.push(value.clone());
                }
            }
            readable.push(LdapPartialAttribute {
                atype: name.clone(),
                vals,
            });
        }
        Ok(readable)
    }
}

// Only ordinary SMTP addresses are public. X500 paths can also be
// encapsulated in an SMTP alias, as in proxy_address_resolver.
fn public_value(name: &str, value: &[u8]) -> Result<bool, AclError> {
    let proxy = name.eq_ignore_ascii_case("proxyAddresses");
    let bytes = if proxy {
        let Some(address) = value
            .strip_prefix(b"SMTP:")
            .or_else(|| value.strip_prefix(b"smtp:"))
        else {
            return Ok(false);
        };
        address
    } else {
        value
    };
    let smtp = proxy || name.eq_ignore_ascii_case("mail");
    const INTERNAL: &[u8] = b"IMCEAEX-";
    if smtp
        && bytes
            .get(..INTERNAL.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(INTERNAL))
    {
        return Ok(false);
    }
    if value.len() > MAX_LITERAL_BYTES {
        return Err(AclError::InvalidEntry);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| AclError::InvalidEntry)?;
    if !valid_text(text) {
        return Err(AclError::InvalidEntry);
    }
    if smtp {
        map_ad_attributes(AdAttributes {
            mail: Some(text),
            ..AdAttributes::default()
        })
        .map_err(|_| AclError::InvalidEntry)?;
    }
    Ok(true)
}

fn valid_text(text: &str) -> bool {
    !text.trim().is_empty() && !text.contains(char::is_control)
}

fn validate_dn(dn: &str) -> Result<(), AclError> {
    if dn.len() > MAX_DN_BYTES || !valid_text(dn) {
        return Err(AclError::InvalidEntry);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclError {
    InvalidScope,
    InvalidRequest,
    InvalidEntry,
}

pub struct RedactionAcl<'a> {
    viewer: Scope<'a>,
    engine: AbpDirectoryEngine<'a>,
    request: &'a LdapSearchRequest,
}

impl<'a> RedactionAcl<'a> {
    /// Check the filter and selectors even when there are no candidates.
    pub fn new(viewer: Scope<'a>, request: &'a LdapSearchRequest) -> Result<Self, AclError> {
        if viewer
            .abp_segment
            .is_some_and(|s| s.len() > MAX_LITERAL_BYTES)
        {
            return Err(AclError::InvalidScope);
        }
        let engine = AbpDirectoryEngine::new(viewer).map_err(|_| AclError::InvalidScope)?;
        if request.attrs.len() > MAX_REQUESTED_ATTRIBUTES
            || request.attrs.iter().any(|s| s.len() > MAX_SELECTOR_BYTES)
            || request.sizelimit < 0
            || request.timelimit < 0
        {
            return Err(AclError::InvalidRequest);
        }
        gal_filter::validate_filter(&request.filter).map_err(|_| AclError::InvalidRequest)?;
        Ok(Self {
            viewer,
            engine,
            request,
        })
    }

    fn visible(&self, object: &TenantRow<GalObject<'_>>) -> bool {
        !object.row.hidden
            && object.tenant_id == self.viewer.tenant_id
            && object.row.segment == self.viewer.abp_segment
    }

    /// A denied filter, invisible object and ordinary non-match all yield
    /// None. Never retry with the original attributes on denial or error.
    pub fn evaluate(
        &self,
        entry: GalEntry<'_>,
        grants: ReadGrants,
    ) -> Result<Option<LdapSearchResultEntry>, AclError> {
        if !grants.allows_filter(&self.request.filter) || !self.visible(&entry.object) {
            return Ok(None);
        }
        validate_dn(entry.object.row.dn)?;
        let groups = if grants.member_of {
            entry.member_of
        } else {
            &[]
        };
        if groups.len() > MAX_GROUPS {
            return Err(AclError::InvalidEntry);
        }
        for group in groups.iter().filter(|group| self.visible(group)) {
            validate_dn(group.row.dn)?;
        }
        let attributes = grants.readable_attributes(entry.attributes)?;
        // The ABP engine scopes each group and uses the same values for
        // matching and projection, independently of selectors and typesOnly.
        let candidate = GalEntry {
            object: entry.object,
            attributes: &attributes,
            member_of: groups,
        };
        let mut result = self
            .engine
            .search_gal(self.request, &[candidate], 1)
            .map_err(|_| AclError::InvalidRequest)?
            .pop();
        if let Some(entry) = &mut result {
            for attr in &mut entry.attributes {
                attr.vals.sort_unstable();
                attr.vals.dedup();
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3_proto::proto::{LdapDerefAliases, LdapSearchScope};
    use LdapFilter::{And, Equality, Not, Or, Present, Substring};

    const VIEWER: Scope<'static> = Scope {
        tenant_id: 7,
        abp_segment: Some("north"),
    };
    const READ: ReadGrants = ReadGrants {
        cn: true,
        mail: true,
        display_name: true,
        proxy_addresses: true,
        member_of: true,
        title: false,
        office: false,
        department: false,
    };

    fn request(filter: LdapFilter, attrs: &[&str]) -> LdapSearchRequest {
        LdapSearchRequest {
            base: String::new(),
            scope: LdapSearchScope::Subtree,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter,
            attrs: attrs.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn object(dn: &str) -> TenantRow<GalObject<'_>> {
        TenantRow {
            tenant_id: VIEWER.tenant_id,
            row: GalObject {
                dn,
                segment: VIEWER.abp_segment,
                hidden: false,
            },
        }
    }

    fn entry(attributes: &[LdapPartialAttribute]) -> GalEntry<'_> {
        GalEntry {
            object: object("cn=ada"),
            attributes,
            member_of: &[],
        }
    }

    fn attr(name: &str, values: &[&str]) -> LdapPartialAttribute {
        LdapPartialAttribute {
            atype: name.into(),
            vals: values.iter().map(|s| s.as_bytes().to_vec()).collect(),
        }
    }

    fn projected(attributes: Vec<LdapPartialAttribute>) -> Option<LdapSearchResultEntry> {
        Some(LdapSearchResultEntry {
            dn: "cn=ada".into(),
            attributes,
        })
    }

    #[test]
    fn wildcard_and_explicit_names_never_grant_access() -> Result<(), AclError> {
        let private = [
            "homePhone",
            "privateNotes",
            "info",
            "objectSid",
            "sIDHistory",
            "manager",
            "abpSegment",
            "tenantId",
            "mail;binary",
            "mail ",
            "2.5.4.3",
            "unknown",
        ];
        let mut attributes = private.map(|name| attr(name, &["private"])).to_vec();
        attributes.extend([
            attr("TITLE", &["private"]),
            attr("CN", &["Ada"]),
            attr("Mail", &["z@example.test", "a@example.test"]),
            attr("MAIL", &["z@example.test"]),
        ]);
        for names in [
            &[][..],
            &["*", "+", "homePhone"],
            &["cN", "CN", "title", "mail", "objectSID"],
        ] {
            let req = request(Present("cn".into()), names);
            let acl = RedactionAcl::new(VIEWER, &req)?;
            for _ in 0..2 {
                assert_eq!(
                    acl.evaluate(entry(&attributes), READ)?,
                    projected(vec![
                        attr("mail", &["a@example.test", "z@example.test"]),
                        attr("cn", &["Ada"]),
                    ])
                );
                attributes.reverse();
            }
        }
        for name in private {
            let filter = Or(vec![
                Present("cn".into()),
                Not(Box::new(Present(name.into()))),
            ]);
            assert!(matches!(
                RedactionAcl::new(VIEWER, &request(filter, &[])),
                Err(AclError::InvalidRequest)
            ));
        }
        Ok(())
    }

    #[test]
    fn denied_predicates_block_negated_and_unused_branches() -> Result<(), AclError> {
        let public = Present("cn".into());
        let private = Equality("TiTlE".into(), "Analyst".into());
        for filter in [
            private.clone(),
            Present("title".into()),
            Substring("title".into(), "A*st".into()),
            Not(Box::new(private.clone())),
            Or(vec![public.clone(), private.clone()]),
            Not(Box::new(And(vec![public.clone(), private.clone()]))),
        ] {
            let req = request(filter, &["cn"]);
            let acl = RedactionAcl::new(VIEWER, &req)?;
            let mut attributes = vec![attr("cn", &["Ada"])];
            assert_eq!(acl.evaluate(entry(&attributes), READ)?, None);
            for value in ["Analyst", "Other", "\0"] {
                attributes.push(attr("title", &[value]));
                assert_eq!(acl.evaluate(entry(&attributes), READ)?, None);
                attributes.pop();
            }
        }
        let req = request(private, &["cn"]);
        let acl = RedactionAcl::new(VIEWER, &req)?;
        let attributes = [attr("cn", &["Ada"]), attr("title", &["analyst"])];
        let granted = ReadGrants {
            title: true,
            ..READ
        };
        assert_eq!(
            acl.evaluate(entry(&attributes), granted)?,
            projected(vec![attr("cn", &["Ada"])])
        );
        assert_eq!(
            acl.evaluate(entry(&attributes), ReadGrants::default())?,
            None
        );
        Ok(())
    }

    #[test]
    fn selectors_and_types_only_do_not_control_matching() -> Result<(), AclError> {
        let attrs = [
            attr("cn", &["Ada"]),
            attr("displayName", &["Ada Lovelace"]),
            attr("office", &["Private"]),
        ];
        let filter = And(vec![
            Substring("displayName".into(), "a*love*ce".into()),
            Not(Box::new(Present("mail".into()))),
        ]);
        for (names, expected) in [
            (vec!["1.1"], vec![]),
            (vec!["office", "cn", "CN"], vec![attr("cn", &[])]),
            (vec!["+"], vec![]),
        ] {
            let mut req = request(filter.clone(), &names);
            req.typesonly = true;
            assert_eq!(
                RedactionAcl::new(VIEWER, &req)?.evaluate(entry(&attrs), READ)?,
                projected(expected)
            );
        }
        Ok(())
    }

    #[test]
    fn hidden_and_out_of_scope_objects_cannot_affect_results() -> Result<(), AclError> {
        let mut denied = [(); 4].map(|_| object("cn=private"));
        denied[0].row.hidden = true;
        denied[1].tenant_id = 8;
        denied[2].row.segment = Some("North");
        denied[3].row.segment = None;
        let attrs = [attr("cn", &["Ada"]), attr("memberOf", &["cn=private"])];
        let req = request(Present("cn".into()), &["1.1"]);
        let acl = RedactionAcl::new(VIEWER, &req)?;
        for mut object in denied {
            object.row.dn = "";
            let candidate = GalEntry {
                object,
                ..entry(&attrs)
            };
            assert_eq!(acl.evaluate(candidate, READ)?, None);
        }
        Ok(())
    }

    #[test]
    fn memberships_require_grant_and_individually_scoped_groups() -> Result<(), AclError> {
        let mut groups = [(); 6].map(|_| object("cn=private"));
        groups[0].row.hidden = true;
        groups[1].tenant_id = 8;
        groups[2].row.segment = Some("south");
        groups[3].row.segment = None;
        groups[4] = object("cn=staff");
        groups[5] = object("cn=staff");
        let attrs = [attr("cn", &["Ada"]), attr("memberOf", &["cn=raw"])];
        let candidate = || GalEntry {
            member_of: &groups,
            ..entry(&attrs)
        };
        for name in ["cn=private", "cn=raw"] {
            let req = request(Equality("MEMBEROF".into(), name.into()), &[]);
            assert_eq!(
                RedactionAcl::new(VIEWER, &req)?.evaluate(candidate(), READ)?,
                None
            );
        }
        let req = request(Present("memberOf".into()), &["memberOf"]);
        let acl = RedactionAcl::new(VIEWER, &req)?;
        assert_eq!(
            acl.evaluate(candidate(), READ)?,
            projected(vec![attr("memberOf", &["cn=staff"])])
        );
        let denied = ReadGrants {
            member_of: false,
            ..READ
        };
        assert_eq!(acl.evaluate(candidate(), denied)?, None);
        let req = request(Present("cn".into()), &["memberOf"]);
        assert_eq!(
            RedactionAcl::new(VIEWER, &req)?.evaluate(candidate(), denied)?,
            projected(vec![])
        );
        Ok(())
    }

    #[test]
    fn internal_proxy_paths_are_neither_visible_nor_searchable() -> Result<(), AclError> {
        let attrs = [
            attr(
                "proxyAddresses",
                &[
                    "X500:/o=internal",
                    "smtp:imceaex-_o=internal_ou=team_cn=ada@example.test",
                    "SMTP:ada@example.test",
                ],
            ),
            attr("mail", &["IMCEAEX-_o=internal_ou=team_cn=ada@example.test"]),
        ];
        for name in ["proxyAddresses", "mail"] {
            let req = request(Substring(name.into(), "*internal*".into()), &[]);
            assert_eq!(
                RedactionAcl::new(VIEWER, &req)?.evaluate(entry(&attrs), READ)?,
                None
            );
        }
        let req = request(Present("proxyAddresses".into()), &[]);
        assert_eq!(
            RedactionAcl::new(VIEWER, &req)?.evaluate(entry(&attrs), READ)?,
            projected(vec![attr("proxyAddresses", &["SMTP:ada@example.test"])])
        );
        Ok(())
    }

    #[test]
    fn bad_scope_and_unbounded_requests_fail_before_evaluation() {
        let mut req = request(Present("cn".into()), &[]);
        let long = "a".repeat(MAX_LITERAL_BYTES + 1);
        for segment in [
            None,
            Some(""),
            Some("*"),
            Some("north "),
            Some("a\nb"),
            Some(&long),
        ] {
            let viewer = Scope {
                abp_segment: segment,
                ..VIEWER
            };
            assert!(matches!(
                RedactionAcl::new(viewer, &req),
                Err(AclError::InvalidScope)
            ));
        }
        let viewer = Scope {
            tenant_id: 0,
            ..VIEWER
        };
        assert!(matches!(
            RedactionAcl::new(viewer, &req),
            Err(AclError::InvalidScope)
        ));
        for selectors in [vec!["*".into(); MAX_REQUESTED_ATTRIBUTES + 1], vec![long]] {
            req.attrs = selectors;
            assert!(matches!(
                RedactionAcl::new(VIEWER, &req),
                Err(AclError::InvalidRequest)
            ));
        }
        req.attrs.clear();
        for _ in 0..gal_filter::MAX_DEPTH {
            req.filter = Not(Box::new(req.filter));
        }
        assert!(matches!(
            RedactionAcl::new(VIEWER, &req),
            Err(AclError::InvalidRequest)
        ));
    }

    #[test]
    fn invalid_or_excessive_visible_data_cannot_produce_partial_matches() -> Result<(), AclError> {
        let req = request(Not(Box::new(Equality("cn".into(), "Bob".into()))), &[]);
        let acl = RedactionAcl::new(VIEWER, &req)?;
        let cn = attr("cn", &["Ada"]);
        let invalid = Err(AclError::InvalidEntry);
        for value in [vec![0xff], vec![0], vec![b'a'; MAX_LITERAL_BYTES + 1]] {
            let bad = LdapPartialAttribute {
                atype: "CN".into(),
                vals: vec![value],
            };
            assert_eq!(acl.evaluate(entry(&[cn.clone(), bad]), READ), invalid);
        }
        let many = vec![cn.clone(); MAX_ATTRIBUTES + 1];
        assert_eq!(acl.evaluate(entry(&many), READ), invalid);
        let full = attr("mail", &["a@example.test"; MAX_VALUES]);
        assert_eq!(acl.evaluate(entry(&[cn, full]), READ), invalid);
        let groups: Vec<_> = (0..=MAX_GROUPS).map(|_| object("cn=group")).collect();
        let candidate = GalEntry {
            member_of: &groups,
            ..entry(&[])
        };
        assert_eq!(acl.evaluate(candidate, READ), invalid);
        let dn = "a".repeat(MAX_DN_BYTES + 1);
        let candidate = GalEntry {
            object: object(&dn),
            ..entry(&[])
        };
        assert_eq!(acl.evaluate(candidate, READ), invalid);
        Ok(())
    }
}
