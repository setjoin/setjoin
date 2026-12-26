//! Bounded Outlook GAL searches on decoded LDAP messages. The caller supplies
//! authorized directory rows and the viewer's address book policy (ABP) segment.
//! Filter validation does not evaluate matches or replace directory authorization.
//! When evaluating memberOf, use only groups visible to that viewer, too.
#![forbid(unsafe_code)]

use ldap3_proto::proto::{
    LdapFilter, LdapPartialAttribute, LdapSearchRequest, LdapSearchResultEntry,
};

pub const MAX_DEPTH: usize = 8;
pub const MAX_NODES: usize = 64;
pub const MAX_WILDCARDS: usize = 16;
pub const MAX_ASSERTION_BYTES: usize = 1024;
pub const MAX_REQUESTED_ATTRIBUTES: usize = 64;

const MEMBER_OF: &str = "memberOf";
const ATTRIBUTES: [&str; 8] = [
    "mail",
    "proxyAddresses",
    "displayName",
    "cn",
    "department",
    "office",
    "title",
    MEMBER_OF,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GalSearchError {
    TooDeep,
    TooManyNodes,
    TooManyWildcards,
    AssertionTooLong,
    InvalidAssertion,
    EmptyGroup,
    UnsupportedAttribute,
    UnsupportedOperator,
    TooManyAttributes,
    InvalidSegment,
}

/// Accept AND, OR, NOT, equality, presence and substring filters. The root has
/// depth one. All branches share the node and wildcard budgets. Presence costs
/// one wildcard. Literal asterisks in assertion text are outside this profile.
pub fn validate_filter(filter: &LdapFilter) -> Result<(), GalSearchError> {
    Budget {
        nodes: MAX_NODES,
        wildcards: MAX_WILDCARDS,
    }
    .visit(filter, 1)
}

struct Budget {
    nodes: usize,
    wildcards: usize,
}

impl Budget {
    fn visit(&mut self, filter: &LdapFilter, depth: usize) -> Result<(), GalSearchError> {
        use GalSearchError::*;
        if depth > MAX_DEPTH {
            return Err(TooDeep);
        }
        self.nodes = self.nodes.checked_sub(1).ok_or(TooManyNodes)?;
        match filter {
            LdapFilter::And(children) | LdapFilter::Or(children) => {
                if children.is_empty() {
                    return Err(EmptyGroup);
                }
                if children.len() > self.nodes {
                    return Err(TooManyNodes);
                }
                for child in children {
                    self.visit(child, depth + 1)?;
                }
                Ok(())
            }
            LdapFilter::Not(child) => self.visit(child, depth + 1),
            LdapFilter::Equality(name, value) => {
                check_attribute(name)?;
                check_assertion(std::iter::once(value))
            }
            LdapFilter::Present(name) => {
                check_attribute(name)?;
                self.charge_wildcards(1)
            }
            LdapFilter::Substring(name, parts) => {
                check_attribute(name)?;
                // initial * any * ... * final has one gap plus one per "any",
                // even when either end is absent. Charge before walking parts.
                self.charge_wildcards(parts.any.len().saturating_add(1))?;
                check_assertion(parts.initial.iter().chain(&parts.any).chain(&parts.final_))
            }
            _ => Err(UnsupportedOperator),
        }
    }

    fn charge_wildcards(&mut self, count: usize) -> Result<(), GalSearchError> {
        self.wildcards = self
            .wildcards
            .checked_sub(count)
            .ok_or(GalSearchError::TooManyWildcards)?;
        Ok(())
    }
}

fn check_attribute(name: &str) -> Result<(), GalSearchError> {
    if ATTRIBUTES
        .iter()
        .any(|attr| name.eq_ignore_ascii_case(attr))
    {
        Ok(())
    } else {
        Err(GalSearchError::UnsupportedAttribute)
    }
}

fn check_assertion<'a>(parts: impl Iterator<Item = &'a String>) -> Result<(), GalSearchError> {
    let mut remaining = MAX_ASSERTION_BYTES;
    for part in parts {
        remaining = remaining
            .checked_sub(part.len())
            .ok_or(GalSearchError::AssertionTooLong)?;
        // This profile permits wildcards only as structured LDAP operators.
        if part.trim().is_empty() || part.contains(['\0', '*']) {
            return Err(GalSearchError::InvalidAssertion);
        }
    }
    if remaining == MAX_ASSERTION_BYTES {
        return Err(GalSearchError::InvalidAssertion);
    }
    Ok(())
}

/// Trusted directory metadata for a result or a referenced group.
pub struct GalObject<'a> {
    pub dn: &'a str,
    pub segment: Option<&'a str>,
    pub hidden: bool,
}

/// Projection prepared once per validated search. Segment IDs are opaque and
/// case-sensitive. Never derive the viewer segment from the search base or filter.
pub struct GalSearch<'a> {
    segment: &'a str,
    attributes: Vec<&'static str>,
    types_only: bool,
}

impl<'a> GalSearch<'a> {
    pub fn new(
        viewer_segment: Option<&'a str>,
        request: &LdapSearchRequest,
    ) -> Result<Self, GalSearchError> {
        let segment = viewer_segment.ok_or(GalSearchError::InvalidSegment)?;
        if segment.is_empty()
            || segment.trim() != segment
            || segment.contains('*')
            || segment.chars().any(char::is_control)
        {
            return Err(GalSearchError::InvalidSegment);
        }
        validate_filter(&request.filter)?;
        if request.attrs.len() > MAX_REQUESTED_ATTRIBUTES {
            return Err(GalSearchError::TooManyAttributes);
        }
        // RFC 4511 §4.5.1.8. Unknown selectors and "1.1" select nothing.
        let all = request.attrs.is_empty() || request.attrs.iter().any(|s| s == "*");
        let attributes = ATTRIBUTES
            .into_iter()
            .filter(|name| all || request.attrs.iter().any(|s| s.eq_ignore_ascii_case(name)))
            .collect();
        Ok(Self {
            segment,
            attributes,
            types_only: request.typesonly,
        })
    }

    fn visible(&self, object: &GalObject<'_>) -> bool {
        !object.hidden && object.segment == Some(self.segment)
    }

    /// Suppress the whole entry, including its DN, when it is outside the ABP.
    /// Raw memberOf values lack visibility metadata, so only individually
    /// scoped group DNs from `member_of` can contribute to that attribute.
    pub fn project_entry(
        &self,
        object: &GalObject<'_>,
        attributes: &[LdapPartialAttribute],
        member_of: &[GalObject<'_>],
    ) -> Option<LdapSearchResultEntry> {
        if !self.visible(object) {
            return None;
        }
        let mut projected = Vec::new();
        for &name in &self.attributes {
            let attribute = if name == MEMBER_OF {
                self.attribute(
                    name,
                    member_of
                        .iter()
                        .filter(|g| self.visible(g))
                        .map(|g| g.dn.as_bytes()),
                )
            } else {
                self.attribute(
                    name,
                    attributes
                        .iter()
                        .filter(|a| a.atype.eq_ignore_ascii_case(name))
                        .flat_map(|a| &a.vals)
                        .map(Vec::as_slice),
                )
            };
            if let Some(attribute) = attribute {
                projected.push(attribute);
            }
        }
        Some(LdapSearchResultEntry {
            dn: object.dn.to_owned(),
            attributes: projected,
        })
    }

    fn attribute<'v>(
        &self,
        name: &str,
        values: impl Iterator<Item = &'v [u8]>,
    ) -> Option<LdapPartialAttribute> {
        let mut values = values.peekable();
        values.peek()?;
        Some(LdapPartialAttribute {
            atype: name.to_owned(),
            vals: if self.types_only {
                vec![]
            } else {
                values.map(<[u8]>::to_vec).collect()
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3_proto::{
        parse_ldap_filter_str,
        proto::{
            LdapDerefAliases, LdapMatchingRuleAssertion, LdapSearchScope, LdapSubstringFilter,
        },
    };
    use GalSearchError::*;

    fn request(attrs: &[&str]) -> LdapSearchRequest {
        LdapSearchRequest {
            base: String::new(),
            scope: LdapSearchScope::Subtree,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: LdapFilter::Present("mail".into()),
            attrs: attrs.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn object() -> GalObject<'static> {
        GalObject {
            dn: "cn=Ada",
            segment: Some("north"),
            hidden: false,
        }
    }

    fn attribute(name: &str, values: &[&str]) -> LdapPartialAttribute {
        LdapPartialAttribute {
            atype: name.into(),
            vals: values.iter().map(|v| v.as_bytes().to_vec()).collect(),
        }
    }

    #[test]
    fn outlook_search_accepts_only_known_attributes_in_every_branch() {
        let filter = parse_ldap_filter_str(
            "(&(|(MAIL=Ada*)(proxyAddresses=*ada*)(displayName=Ada*)(cn=Ada))\
             (department=Research)(office=East)(!(title=Intern))(memberOf=*))",
        )
        .unwrap();
        assert_eq!(validate_filter(&filter), Ok(()));
        for name in [
            "",
            "mail ",
            "mail;binary",
            "objectClass",
            "segment",
            "hidden",
        ] {
            let mut search = request(&[]);
            search.filter = LdapFilter::Or(vec![
                search.filter,
                LdapFilter::Not(Box::new(LdapFilter::Present(name.into()))),
            ]);
            assert!(matches!(
                GalSearch::new(Some("north"), &search),
                Err(UnsupportedAttribute)
            ));
        }
    }

    #[test]
    fn rejects_unsupported_operators_and_empty_groups() {
        for filter in [
            LdapFilter::GreaterOrEqual("cn".into(), "a".into()),
            LdapFilter::LessOrEqual("cn".into(), "z".into()),
            LdapFilter::Approx("cn".into(), "a".into()),
            LdapFilter::Extensible(LdapMatchingRuleAssertion {
                matching_rule: None,
                type_: Some("cn".into()),
                match_value: "a".into(),
                dn_attributes: true,
            }),
        ] {
            assert_eq!(validate_filter(&filter), Err(UnsupportedOperator));
        }
        for filter in [LdapFilter::And(vec![]), LdapFilter::Or(vec![])] {
            assert_eq!(validate_filter(&filter), Err(EmptyGroup));
        }
    }

    #[test]
    fn depth_and_total_nodes_include_boolean_operators() {
        let leaf = LdapFilter::Equality("cn".into(), "Ada".into());
        let mut deep = leaf.clone();
        for _ in 1..MAX_DEPTH {
            deep = LdapFilter::Not(Box::new(deep));
        }
        assert_eq!(validate_filter(&deep), Ok(()));
        assert_eq!(
            validate_filter(&LdapFilter::Not(Box::new(deep))),
            Err(TooDeep)
        );

        let wide = LdapFilter::Or(vec![leaf; MAX_NODES - 1]);
        assert_eq!(validate_filter(&wide), Ok(()));
        assert_eq!(
            validate_filter(&LdapFilter::And(vec![wide])),
            Err(TooManyNodes)
        );
    }

    #[test]
    fn wildcard_budget_counts_gaps_and_presence_across_branches() {
        let substring = |count| {
            LdapFilter::Substring(
                "cn".into(),
                LdapSubstringFilter {
                    any: vec!["a".into(); count],
                    ..Default::default()
                },
            )
        };
        let limit = substring(MAX_WILDCARDS - 1);
        assert_eq!(validate_filter(&limit), Ok(()));
        assert_eq!(
            validate_filter(&substring(MAX_WILDCARDS)),
            Err(TooManyWildcards)
        );
        let combined = LdapFilter::Or(vec![limit, request(&[]).filter]);
        assert_eq!(validate_filter(&combined), Err(TooManyWildcards));
    }

    #[test]
    fn rejects_degenerate_patterns_and_caps_combined_assertion_bytes() {
        for pattern in ["*", "a**b", "a* *b"] {
            let filter = LdapFilter::Substring("cn".into(), pattern.into());
            assert_eq!(validate_filter(&filter), Err(InvalidAssertion));
        }
        for value in ["", "  ", "a\0b", "****"] {
            let filter = LdapFilter::Equality("mail".into(), value.into());
            assert_eq!(validate_filter(&filter), Err(InvalidAssertion));
        }
        let value = "é".repeat(MAX_ASSERTION_BYTES / 2);
        let filter = LdapFilter::Equality("cn".into(), value.clone());
        assert_eq!(validate_filter(&filter), Ok(()));
        let too_long = LdapFilter::Substring("cn".into(), format!("{value}*b").into());
        assert_eq!(validate_filter(&too_long), Err(AssertionTooLong));
    }

    #[test]
    fn viewer_segment_rejects_embedded_controls() {
        let req = request(&[]);
        for segment in [
            "n\0orth",
            "n\torth",
            "n\north",
            "n\u{7f}orth",
            "n\u{85}orth",
        ] {
            assert!(matches!(
                GalSearch::new(Some(segment), &req),
                Err(InvalidSegment)
            ));
        }
        assert!(GalSearch::new(Some("north east"), &req).is_ok());
    }

    #[test]
    fn scope_fails_closed_before_even_returning_a_dn() {
        let req = request(&["1.1"]);
        for segment in [None, Some(""), Some(" "), Some("*"), Some("north ")] {
            assert!(matches!(GalSearch::new(segment, &req), Err(InvalidSegment)));
        }
        let search = GalSearch::new(Some("north"), &req).unwrap();
        for segment in [
            None,
            Some(""),
            Some("North"),
            Some("north/east"),
            Some("south"),
        ] {
            let row = GalObject {
                segment,
                ..object()
            };
            assert!(search.project_entry(&row, &[], &[]).is_none());
        }
        let hidden = GalObject {
            hidden: true,
            ..object()
        };
        assert!(search.project_entry(&hidden, &[], &[]).is_none());
        let result = search
            .project_entry(&object(), &[attribute("mail", &["a"])], &[])
            .unwrap();
        assert_eq!(result.dn, object().dn);
        assert!(result.attributes.is_empty());
    }

    #[test]
    fn all_attributes_still_scopes_memberships_and_omits_private_fields() {
        let attrs = [
            attribute("MAIL", &["ada@example.test"]),
            attribute(
                "proxyAddresses",
                &["SMTP:ada@example.test", "smtp:a@example.test"],
            ),
            attribute("segment", &["north"]),
            attribute("MEMBEROF", &["cn=unscoped"]),
        ];
        let groups = [
            GalObject {
                dn: "cn=staff",
                ..object()
            },
            GalObject {
                dn: "cn=other",
                segment: Some("south"),
                ..object()
            },
            GalObject {
                dn: "cn=hidden",
                hidden: true,
                ..object()
            },
        ];
        for req in [request(&[]), request(&["*", "segment"])] {
            let search = GalSearch::new(Some("north"), &req).unwrap();
            let result = search.project_entry(&object(), &attrs, &groups).unwrap();
            assert_eq!(
                result.attributes,
                [
                    attribute("mail", &["ada@example.test"]),
                    attrs[1].clone(),
                    attribute("memberOf", &["cn=staff"]),
                ]
            );
        }
    }

    #[test]
    fn named_projection_returns_only_the_selected_values() {
        let search = GalSearch::new(Some("north"), &request(&["dISPLAYname", "segment"])).unwrap();
        let attrs = [
            attribute("cn", &["Ada"]),
            attribute("DISPLAYNAME", &["Ada Example"]),
            attribute("segment", &["north"]),
        ];
        let result = search.project_entry(&object(), &attrs, &[]).unwrap();
        assert_eq!(
            result.attributes,
            [attribute("displayName", &["Ada Example"])]
        );
        let hidden = GalObject {
            hidden: true,
            ..object()
        };
        assert!(search.project_entry(&hidden, &attrs, &[]).is_none());
    }

    #[test]
    fn types_only_deduplicates_selectors_and_hides_invisible_membership() {
        let mut req = request(&["CN", "cn", "memberOf", "unknown"]);
        req.typesonly = true;
        let search = GalSearch::new(Some("north"), &req).unwrap();
        let attrs = [attribute("cn", &["Ada"]), attribute("title", &["Analyst"])];
        let group = GalObject {
            hidden: true,
            ..object()
        };
        let result = search.project_entry(&object(), &attrs, &[group]).unwrap();
        assert_eq!(result.attributes, [attribute("cn", &[])]);
        req.attrs = vec!["cn".into(); MAX_REQUESTED_ATTRIBUTES + 1];
        assert!(matches!(
            GalSearch::new(Some("north"), &req),
            Err(TooManyAttributes)
        ));
    }
}
