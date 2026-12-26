//! Preflight one RFC 4515 filter or a decoded Outlook GAL tree. Bind the
//! guard to server-side tenant policy and pass the current authenticated
//! session on every call. Base scope, visibility and attribute grants still
//! apply separately. No pattern is compiled or evaluated here.
#![forbid(unsafe_code)]

use crate::attr_filter_depth_guard::{self as text, FilterError};
use crate::gal_filter::{self, GalSearchError};
use crate::search_timeout_guard::SearchPrincipal;
use ldap3_proto::proto::{LdapFilter, LdapResultCode};
use LdapResultCode::{
    AdminLimitExceeded, InappropriateMatching, InsufficentAccessRights, OperationsError,
    ProtocolError, UnwillingToPerform,
};

/// Per assertion, in addition to the shared whole-tree wildcard budget.
pub const MAX_SUBSTRING_WILDCARDS: usize = 3;

/// Set only for indexes usable for leading-wildcard searches in this scope.
/// An equality or sort index alone is insufficient.
#[derive(Clone, Copy, Default)]
pub struct SubstringIndexes {
    pub cn: bool,
    pub display_name: bool,
    pub mail: bool,
    pub proxy_addresses: bool,
}

impl SubstringIndexes {
    fn supports(self, name: &str) -> bool {
        [
            ("cn", self.cn),
            ("displayName", self.display_name),
            ("mail", self.mail),
            ("proxyAddresses", self.proxy_addresses),
        ]
        .into_iter()
        .any(|(attr, enabled)| enabled && attr.eq_ignore_ascii_case(name))
    }
}

pub struct FilterAstDepthGuard {
    tenant_id: i64,
    indexes: SubstringIndexes,
}

impl FilterAstDepthGuard {
    pub fn new(tenant_id: i64, indexes: SubstringIndexes) -> Result<Self, LdapResultCode> {
        if tenant_id <= 0 {
            return Err(OperationsError);
        }
        Ok(Self { tenant_id, indexes })
    }

    fn budget(&self, principal: Option<SearchPrincipal>) -> Result<PatternBudget, LdapResultCode> {
        if !principal.is_some_and(|p| p.tenant_id == self.tenant_id && p.user_id > 0) {
            return Err(InsufficentAccessRights);
        }
        Ok(PatternBudget {
            indexes: self.indexes,
            wildcards: text::MAX_WILDCARDS,
            leading: text::MAX_LEADING_WILDCARDS,
        })
    }

    /// Check the entire text before building an AST. The shared parser
    /// counts the root at depth one and charges operators as well as leaves.
    pub fn admit(
        &self,
        principal: Option<SearchPrincipal>,
        filter: &str,
    ) -> Result<(), LdapResultCode> {
        let mut budget = self.budget(principal)?;
        text::validate_filter(filter).map_err(text_error)?;

        // After validation, every '(' begins an operator or an item. Literal
        // parentheses must be hex escapes. Split before decoding so escaped
        // delimiters and stars can never change the tree or pattern shape.
        let mut scratch = [0; text::MAX_ASSERTION_BYTES + MAX_SUBSTRING_WILDCARDS];
        for node in filter.split('(').skip(1) {
            if matches!(node, "&" | "|" | "!") {
                continue;
            }
            let (item, _) = node.split_once(')').ok_or(ProtocolError)?;
            let (lhs, value) = item.split_once('=').ok_or(ProtocolError)?;
            let name = lhs.strip_suffix(['~', '>', '<']).unwrap_or(lhs);
            let stars = value.matches('*').count();
            let leading = value.starts_with('*') && value != "*";
            let decoded = decode(value, &mut scratch)?;
            budget.assertion(name, stars, leading, std::iter::once(decoded))?;
        }
        Ok(())
    }

    /// Apply the narrower GAL attribute and operator profile to a BER-decoded
    /// tree. Its assertion values are already literal text, never hex escapes.
    pub fn admit_gal(
        &self,
        principal: Option<SearchPrincipal>,
        filter: &LdapFilter,
    ) -> Result<(), LdapResultCode> {
        let mut budget = self.budget(principal)?;
        gal_filter::validate_filter(filter).map_err(|error| match error {
            GalSearchError::TooDeep
            | GalSearchError::TooManyNodes
            | GalSearchError::TooManyWildcards
            | GalSearchError::AssertionTooLong => AdminLimitExceeded,
            GalSearchError::UnsupportedAttribute => UnwillingToPerform,
            GalSearchError::UnsupportedOperator => InappropriateMatching,
            _ => ProtocolError,
        })?;
        budget.visit_gal(filter)
    }
}

fn text_error(error: FilterError) -> LdapResultCode {
    use FilterError::*;
    match error {
        TooLong
        | TooDeep
        | TooManyNodes
        | TooManyBranches
        | TooManyWildcards
        | TooManyLeadingWildcards
        | AssertionTooLong
        | AllocationFailed => AdminLimitExceeded,
        ForbiddenAttribute => UnwillingToPerform,
        ConsecutiveWildcards | InvalidSyntax | InvalidEscape | InvalidText => ProtocolError,
    }
}

// The shared parser has checked each fragment's UTF-8 and combined length.
// Decode once more for the additional invisible characters and ILIKE syntax.
fn decode<'a>(value: &'a str, scratch: &'a mut [u8]) -> Result<&'a str, LdapResultCode> {
    if !value.contains('\\') {
        return Ok(value);
    }
    let mut input = value.bytes();
    let mut len = 0usize;
    while let Some(byte) = input.next() {
        let byte = if byte == b'\\' {
            let pair = [
                input.next().ok_or(ProtocolError)?,
                input.next().ok_or(ProtocolError)?,
            ];
            let hex = std::str::from_utf8(&pair).map_err(|_| ProtocolError)?;
            u8::from_str_radix(hex, 16).map_err(|_| ProtocolError)?
        } else {
            byte
        };
        *scratch.get_mut(len).ok_or(AdminLimitExceeded)? = byte;
        len = len.checked_add(1).ok_or(AdminLimitExceeded)?;
    }
    std::str::from_utf8(scratch.get(..len).ok_or(AdminLimitExceeded)?).map_err(|_| ProtocolError)
}

struct PatternBudget {
    indexes: SubstringIndexes,
    wildcards: usize,
    leading: usize,
}

impl PatternBudget {
    // Only called after gal_filter has bounded depth, nodes and literal bytes.
    fn visit_gal(&mut self, filter: &LdapFilter) -> Result<(), LdapResultCode> {
        match filter {
            LdapFilter::And(children) | LdapFilter::Or(children) => {
                if children.len() > text::MAX_BRANCHES {
                    return Err(AdminLimitExceeded);
                }
                children.iter().try_for_each(|child| self.visit_gal(child))
            }
            LdapFilter::Not(child) => self.visit_gal(child),
            LdapFilter::Present(name) => self.assertion(name, 1, false, std::iter::empty()),
            LdapFilter::Equality(name, value) => {
                self.assertion(name, 0, false, std::iter::once(value.as_str()))
            }
            LdapFilter::Substring(name, parts) => self.assertion(
                name,
                parts.any.len().checked_add(1).ok_or(AdminLimitExceeded)?,
                parts.initial.is_none(),
                parts
                    .initial
                    .iter()
                    .chain(&parts.any)
                    .chain(&parts.final_)
                    .map(String::as_str),
            ),
            _ => Err(InappropriateMatching),
        }
    }

    fn assertion<'a>(
        &mut self,
        name: &str,
        mut wildcards: usize,
        mut leading: bool,
        parts: impl Iterator<Item = &'a str>,
    ) -> Result<(), LdapResultCode> {
        // filter::assertion trims and removes stars before ILIKE. An escaped
        // star costs no LDAP gap, but cannot hide a leading '%' or '_'.
        for (index, part) in parts.enumerate() {
            if part.chars().any(forbidden) {
                return Err(ProtocolError);
            }
            if index == 0 {
                let prefix = part.trim_start().trim_start_matches('*');
                leading |= prefix.starts_with(['%', '_']);
            }
            wildcards = wildcards
                .checked_add(part.matches(['%', '_']).count())
                .ok_or(AdminLimitExceeded)?;
        }
        if wildcards > MAX_SUBSTRING_WILDCARDS {
            return Err(AdminLimitExceeded);
        }
        self.wildcards = self
            .wildcards
            .checked_sub(wildcards)
            .ok_or(AdminLimitExceeded)?;
        if leading {
            self.leading = self.leading.checked_sub(1).ok_or(AdminLimitExceeded)?;
            if !self.indexes.supports(name) {
                return Err(UnwillingToPerform);
            }
        }
        Ok(())
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'
                | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3_proto::proto::{LdapFilter::*, LdapSubstringFilter};

    const BOUND: Option<SearchPrincipal> = Some(SearchPrincipal {
        tenant_id: 7,
        user_id: 41,
    });

    fn guard() -> FilterAstDepthGuard {
        FilterAstDepthGuard::new(
            7,
            SubstringIndexes {
                cn: true,
                mail: true,
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn checks_the_current_bind_before_syntax_size_or_index_policy() {
        for tenant in [-1, 0] {
            assert!(matches!(
                FilterAstDepthGuard::new(tenant, SubstringIndexes::default()),
                Err(OperationsError)
            ));
        }
        let guard = guard();
        let oversized = "(".repeat(text::MAX_FILTER_BYTES + 1);
        for principal in [
            None,
            Some(SearchPrincipal {
                tenant_id: 7,
                user_id: 0,
            }),
            Some(SearchPrincipal {
                tenant_id: 7,
                user_id: -1,
            }),
            Some(SearchPrincipal {
                tenant_id: 8,
                user_id: 41,
            }),
        ] {
            for filter in ["(cn=Ada)", "(title=*A)", r"(cn=\xx)", &oversized] {
                assert_eq!(guard.admit(principal, filter), Err(InsufficentAccessRights));
            }
            assert_eq!(
                guard.admit_gal(principal, &Or(vec![])),
                Err(InsufficentAccessRights)
            );
        }
        assert_eq!(guard.admit(BOUND, &oversized), Err(AdminLimitExceeded));
    }

    #[test]
    fn bounds_depth_and_every_boolean_branch() {
        let guard = guard();
        let depth = text::MAX_DEPTH - 1;
        let full = format!("{}(cn=x){}", "(!".repeat(depth), ")".repeat(depth));
        assert_eq!(guard.admit(BOUND, &full), Ok(()));
        assert_eq!(
            guard.admit(BOUND, &format!("(!{full})")),
            Err(AdminLimitExceeded)
        );
        for op in ['&', '|'] {
            let children = "(cn=x)".repeat(text::MAX_BRANCHES);
            assert_eq!(guard.admit(BOUND, &format!("(!({op}{children}))")), Ok(()));
            assert_eq!(
                guard.admit(BOUND, &format!("(!({op}{children}(cn=y)))")),
                Err(AdminLimitExceeded)
            );
        }
    }

    #[test]
    fn counts_all_operators_and_leaves_across_siblings() {
        let group = format!("(|{})", "(cn=x)".repeat(15));
        // Three 16-node groups, one 15-node group and the root.
        let full = format!("(&{}(&{}))", group.repeat(3), "(cn=x)".repeat(14));
        assert_eq!(guard().admit(BOUND, &full), Ok(()));
        assert_eq!(
            guard().admit(BOUND, &format!("(!{full})")),
            Err(AdminLimitExceeded)
        );
    }

    #[test]
    fn requires_exact_index_evidence_only_for_leading_patterns() {
        let guard = guard();
        assert_eq!(
            guard.admit(
                BOUND,
                "(&(objectClass=*)(|(cN=*a*b*)(MAIL=*org))(!(title=A*)))"
            ),
            Ok(())
        );
        for filter in [
            "(title=*a)",
            "(cn;binary=*a)",
            "(unknown=*a)",
            "(userPassword=*)",
            "(|(cn=x)(!(displayName=*a*)))",
            r"(&(cn=\28title=\29)(!(title=\25x)))",
            "(title= _x)",
            r"(title=\2a\25x)",
            r"(title= \2A\2a_x)",
        ] {
            assert_eq!(guard.admit(BOUND, filter), Err(UnwillingToPerform));
        }
        let absent = FilterAstDepthGuard::new(7, SubstringIndexes::default()).unwrap();
        assert_eq!(absent.admit(BOUND, "(cn=*x)"), Err(UnwillingToPerform));
        assert_eq!(absent.admit(BOUND, "(cn=*)"), Ok(()));
    }

    #[test]
    fn limits_single_patterns_and_combined_work_including_like_metacharacters() {
        let guard = guard();
        for filter in ["(cn=*a*b*c*)", "(cn=a*b*c*d*e)", r"(cn=\25a*b\5fc*)"] {
            assert_eq!(guard.admit(BOUND, filter), Err(AdminLimitExceeded));
        }
        let full = "(cn=a*b*c*)".repeat(5);
        assert_eq!(guard.admit(BOUND, &format!("(&{full}(title=*))")), Ok(()));
        assert_eq!(
            guard.admit(BOUND, &format!(r"(&{full}(!(mail=a\25b_*)))")),
            Err(AdminLimitExceeded)
        );
        let leading = "(mail=*x)".repeat(text::MAX_LEADING_WILDCARDS);
        assert_eq!(guard.admit(BOUND, &format!("(|{leading}(cn=*))")), Ok(()));
        assert_eq!(
            guard.admit(BOUND, &format!("(|{leading}(!(cn=*y)))")),
            Err(AdminLimitExceeded)
        );
    }

    #[test]
    fn escaped_delimiters_are_literals_and_lengths_count_decoded_octets() {
        let guard = guard();
        assert_eq!(
            guard.admit(BOUND, r"(&(title=\2a\2A\2a\2A\28\29\5c)(cn=J\C3\b6rg*))"),
            Ok(())
        );
        let full = r"\61".repeat(text::MAX_ASSERTION_BYTES - 2);
        assert_eq!(guard.admit(BOUND, &format!("(cn=*{full}*bc*)")), Ok(()));
        assert_eq!(
            guard.admit(BOUND, &format!("(cn=*{full}*bcd*)")),
            Err(AdminLimitExceeded)
        );
    }

    #[test]
    fn rejects_malformed_input_without_a_diagnostic() {
        for filter in [
            "",
            "(|)",
            "(!)",
            "(!(cn=a)(cn=b))",
            "(cn=a)(cn=b)",
            "(cn=a)junk",
            "(&(cn=a)",
            "(cn=**)",
            "(cn=x**y)",
            "(cn~=a*)",
            r"(cn=\)",
            r"(cn=\a)",
            r"(cn=\+1)",
            r"(cn=secret\gg)",
            r"(cn=\ff)",
            r"(cn=\c3*\a9)",
            r"(cn=\00)",
        ] {
            assert_eq!(guard().admit(BOUND, filter), Err(ProtocolError));
        }
    }

    #[test]
    fn rejects_invisible_text_raw_and_hex_encoded_in_late_branches() {
        let guard = guard();
        for c in [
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
            '\u{2060}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let escaped: String = c
                .encode_utf8(&mut [0; 4])
                .bytes()
                .map(|byte| format!(r"\{byte:02x}"))
                .collect();
            for value in [c.to_string(), escaped] {
                let filter = format!("(|(cn=x)(!(title=a*b{value}c)))");
                assert_eq!(guard.admit(BOUND, &filter), Err(ProtocolError));
            }
            assert_eq!(
                guard.admit_gal(BOUND, &Equality("cn".into(), format!("x{c}"))),
                Err(ProtocolError)
            );
        }
    }

    #[test]
    fn decoded_gal_enforces_tree_limits_before_pattern_checks() {
        let guard = guard();
        let leaf = Equality("cn".into(), "Ada".into());
        let mut deep = leaf.clone();
        for _ in 1..text::MAX_DEPTH {
            deep = Not(Box::new(deep));
        }
        assert_eq!(guard.admit_gal(BOUND, &deep), Ok(()));
        assert_eq!(
            guard.admit_gal(BOUND, &Not(Box::new(deep))),
            Err(AdminLimitExceeded)
        );

        let mut groups = vec![Or(vec![leaf.clone(); 15]); 3];
        groups.push(Or(vec![leaf; 14]));
        let full = And(groups);
        assert_eq!(guard.admit_gal(BOUND, &full), Ok(()));
        assert_eq!(
            guard.admit_gal(BOUND, &Not(Box::new(full))),
            Err(AdminLimitExceeded)
        );
        assert_eq!(guard.admit_gal(BOUND, &And(vec![])), Err(ProtocolError));
    }

    #[test]
    fn decoded_gal_charges_gaps_and_checks_nested_unindexed_operands() {
        let guard = guard();
        let pattern = |name: &str, count| {
            Substring(
                name.into(),
                LdapSubstringFilter {
                    any: vec!["a".into(); count],
                    ..Default::default()
                },
            )
        };
        assert_eq!(guard.admit_gal(BOUND, &pattern("CN", 2)), Ok(()));
        assert_eq!(
            guard.admit_gal(BOUND, &pattern("cn", 3)),
            Err(AdminLimitExceeded)
        );
        let present = Present("title".into());
        assert_eq!(guard.admit_gal(BOUND, &present), Ok(()));
        let denied = Or(vec![present, Not(Box::new(pattern("title", 1)))]);
        assert_eq!(guard.admit_gal(BOUND, &denied), Err(UnwillingToPerform));
        let literal = Equality("cn".into(), r"\00".into());
        assert_eq!(guard.admit_gal(BOUND, &literal), Ok(()));
        assert_eq!(
            guard.admit_gal(BOUND, &And(vec![literal; text::MAX_BRANCHES + 1])),
            Err(AdminLimitExceeded)
        );
    }
}
