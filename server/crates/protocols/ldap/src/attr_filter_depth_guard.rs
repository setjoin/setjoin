//! Admission for one RFC 4515 text filter, before constructing a search tree.
//! The caller still owns directory scope, attribute grants and BER admission.
#![forbid(unsafe_code)]

pub use crate::gal_filter::{MAX_ASSERTION_BYTES, MAX_DEPTH, MAX_NODES, MAX_WILDCARDS};

pub const MAX_FILTER_BYTES: usize = 8192;
/// Immediate children of any one AND or OR.
pub const MAX_BRANCHES: usize = 16;
/// Substrings without an initial literal, across the entire filter.
pub const MAX_LEADING_WILDCARDS: usize = 4;

// Only exact public names. Unknown aliases, numeric OIDs, attribute options
// and extensible matches could otherwise probe credentials or unnamed fields.
const SEARCH_ATTRIBUTES: &[&str] = &[
    "objectClass",
    "objectCategory",
    "cn",
    "sn",
    "givenName",
    "displayName",
    "uid",
    "sAMAccountName",
    "userPrincipalName",
    "mail",
    "mailNickname",
    "proxyAddresses",
    "telephoneNumber",
    "title",
    "department",
    "company",
    "office",
    "physicalDeliveryOfficeName",
    "o",
    "ou",
    "dc",
    "member",
    "memberOf",
    "distinguishedName",
];

/// Only categories may leave the parser, even for malformed input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FilterError {
    TooLong,
    TooDeep,
    TooManyNodes,
    TooManyBranches,
    TooManyWildcards,
    TooManyLeadingWildcards,
    ConsecutiveWildcards,
    ForbiddenAttribute,
    InvalidSyntax,
    InvalidEscape,
    InvalidText,
    AssertionTooLong,
    AllocationFailed,
}

/// Accept Boolean filters, simple comparisons, presence and substrings.
/// The root has depth one. Every operator and leaf costs one node. Presence
/// costs one wildcard but does not consume a leading substring wildcard.
/// Consecutive wildcards and blank literals are refused.
pub fn validate_filter(filter: &str) -> Result<(), FilterError> {
    if filter.len() > MAX_FILTER_BYTES {
        return Err(FilterError::TooLong);
    }
    let mut budget = Budget {
        nodes: MAX_NODES,
        wildcards: MAX_WILDCARDS,
        leading: MAX_LEADING_WILDCARDS,
    };
    let rest = budget.node(filter, MAX_DEPTH)?;
    if !rest.is_empty() {
        return Err(FilterError::InvalidSyntax);
    }
    Ok(())
}

struct Budget {
    nodes: usize,
    wildcards: usize,
    leading: usize,
}

impl Budget {
    // Consume exactly one node. Each recursive call gets one less level,
    // while siblings spend the same node and wildcard budgets.
    fn node<'a>(&mut self, input: &'a str, depth: usize) -> Result<&'a str, FilterError> {
        use FilterError::*;
        let depth = depth.checked_sub(1).ok_or(TooDeep)?;
        self.nodes = self.nodes.checked_sub(1).ok_or(TooManyNodes)?;
        let body = input.strip_prefix('(').ok_or(InvalidSyntax)?;
        let rest = if let Some(mut children) = body.strip_prefix(['&', '|']) {
            if !children.starts_with('(') {
                return Err(InvalidSyntax);
            }
            let mut branches = MAX_BRANCHES;
            while children.starts_with('(') {
                branches = branches.checked_sub(1).ok_or(TooManyBranches)?;
                children = self.node(children, depth)?;
            }
            children
        } else if let Some(child) = body.strip_prefix('!') {
            self.node(child, depth)?
        } else {
            // A literal ')' must be encoded as \29, so the first ')' ends
            // the item even when its assertion contains escaped parentheses.
            let (item, tail) = body.split_once(')').ok_or(InvalidSyntax)?;
            self.item(item)?;
            return Ok(tail);
        };
        rest.strip_prefix(')').ok_or(InvalidSyntax)
    }

    fn item(&mut self, item: &str) -> Result<(), FilterError> {
        use FilterError::*;
        let (lhs, value) = item.split_once('=').ok_or(InvalidSyntax)?;
        let comparison = lhs.strip_suffix(['~', '>', '<']);
        let name = comparison.unwrap_or(lhs);
        if !SEARCH_ATTRIBUTES
            .iter()
            .any(|attr| name.eq_ignore_ascii_case(attr))
        {
            return Err(ForbiddenAttribute);
        }
        if value.contains('(') || (comparison.is_some() && value.contains('*')) {
            return Err(InvalidSyntax);
        }
        // Split before decoding. An escaped \2a is always literal data.
        if value.contains("**") {
            return Err(ConsecutiveWildcards);
        }
        let stars = value.matches('*').count();
        self.wildcards = self.wildcards.checked_sub(stars).ok_or(TooManyWildcards)?;
        if value == "*" {
            return Ok(());
        }
        if value.starts_with('*') {
            self.leading = self.leading.checked_sub(1).ok_or(TooManyLeadingWildcards)?;
        }
        if value.is_empty() {
            return Err(InvalidText);
        }
        let mut remaining = MAX_ASSERTION_BYTES;
        for part in value.split('*').filter(|part| !part.is_empty()) {
            let len = check_literal(part)?;
            remaining = remaining.checked_sub(len).ok_or(AssertionTooLong)?;
        }
        Ok(())
    }
}

// Validate each fragment separately so UTF-8 cannot span a wildcard.
fn check_literal(part: &str) -> Result<usize, FilterError> {
    use FilterError::*;
    let mut decoded = Vec::new();
    let text = if part.contains('\\') {
        decoded
            .try_reserve_exact(part.len().min(MAX_ASSERTION_BYTES))
            .map_err(|_| AllocationFailed)?;
        let mut bytes = part.bytes();
        while let Some(byte) = bytes.next() {
            if decoded.len() == MAX_ASSERTION_BYTES {
                return Err(AssertionTooLong);
            }
            let byte = if byte == b'\\' {
                let mut hex = || char::from(bytes.next()?).to_digit(16);
                let high = hex().ok_or(InvalidEscape)?;
                let low = hex().ok_or(InvalidEscape)?;
                u8::try_from((high << 4) | low).map_err(|_| InvalidEscape)?
            } else {
                byte
            };
            decoded.push(byte);
        }
        std::str::from_utf8(&decoded).map_err(|_| InvalidText)?
    } else {
        part
    };
    if text.trim().is_empty() || text.chars().any(forbidden) {
        return Err(InvalidText);
    }
    Ok(text.len())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2066}'..='\u{206f}' | '\u{feff}'
        )
}

#[cfg(test)]
mod tests {
    use super::{FilterError::*, *};

    #[test]
    fn accepts_complete_searches_and_literal_escapes() {
        for filter in [
            "(&(objectClass=person)(|(MaIL=ada*)(cn=*Ada*))(!(sn=Guest)))",
            "(|(cn~=Ada Lovelace)(sn>=A)(sn<=Z))",
            "(memberOf=cn=Team,ou=People,dc=example)",
            r"(cn=J\c3\B6rg \28研发\29\5c\2A)",
            r"(cn=*\2a*)",
            r"(cn=\28userPassword=literal\29)",
            &format!("(cn={})", r"\2a".repeat(MAX_WILDCARDS + 1)),
        ] {
            assert_eq!(validate_filter(filter), Ok(()));
        }
    }

    #[test]
    fn requires_one_complete_root_and_correct_boolean_arity() {
        for filter in [
            "",
            "cn=x",
            "()",
            "(&)",
            "(|)",
            "(!)",
            "(!(cn=x)(sn=y))",
            "((cn=x))",
            "(&cn=x)",
            "(|x(cn=y))",
            "(&(cn=x) (sn=y))",
            "(cn=x)(sn=y)",
            "(cn=x))",
            "(&(cn=x)",
            "(cn=x)junk",
            " (cn=x)",
            "(cn=x)\n",
            "(cn=x(sn=y)",
            "(cn)",
            "(=x)",
            "(cn=)",
            "(cn=  )",
            r"(cn=*\20*)",
            "(cn~=*)",
            "(sn>=a*)",
            "(sn<=*b)",
            "(cn>>=x)",
        ] {
            assert!(validate_filter(filter).is_err());
        }
    }

    #[test]
    fn checks_every_operand_including_negated_and_late_branches() {
        for name in [
            "UsErPaSsWoRd",
            "unicodePwd",
            "msDS-KeyCredentialLink",
            "msDS-ManagedPassword",
            "ms-Mcs-AdmPwd",
            "msLAPS-Password",
            "supplementalCredentials",
            "dBCSPwd",
            "ntPwdHistory",
            "lmPwdHistory",
            "krbPrincipalKey",
            "authPassword",
            "userPassword;binary",
            "2.5.4.35",
            "1.2.840.113556.1.4.90",
            "unknown",
            " cn",
            "cn ",
            "cn;binary",
            "cn:dn:",
            ":caseIgnoreMatch:",
            r"user\50assword",
            "c\u{202e}n",
        ] {
            for assertion in ["=*", "=*test", "~=a", ">=a", "<=b", ":dn:=x"] {
                let input = format!("(&(|(cn=x)(!(mail=y)))(!({name}{assertion})))");
                assert_eq!(validate_filter(&input), Err(ForbiddenAttribute));
            }
        }
    }

    #[test]
    fn bounds_depth_before_descending_even_without_closing_delimiters() {
        let full = format!(
            "{}(cn=x){}",
            "(!".repeat(MAX_DEPTH - 1),
            ")".repeat(MAX_DEPTH - 1)
        );
        assert_eq!(validate_filter(&full), Ok(()));
        assert_eq!(validate_filter(&format!("(|{full})")), Err(TooDeep));
        assert_eq!(
            validate_filter(&"(!".repeat(MAX_FILTER_BYTES / 2)),
            Err(TooDeep)
        );
    }

    #[test]
    fn counts_children_per_group_and_nodes_across_groups() {
        let leaf = "(cn=x)";
        for op in ['&', '|'] {
            let full = leaf.repeat(MAX_BRANCHES);
            assert_eq!(validate_filter(&format!("({op}{full})")), Ok(()));
            assert_eq!(
                validate_filter(&format!("({op}{full}{leaf})")),
                Err(TooManyBranches)
            );
        }
        // Four groups consume 63 nodes in total, plus the root.
        let group = format!("(|{})", leaf.repeat(15));
        let full = format!("(&{}(&{}))", group.repeat(3), leaf.repeat(14));
        assert_eq!(validate_filter(&full), Ok(()));
        assert_eq!(validate_filter(&format!("(!{full})")), Err(TooManyNodes));
    }

    #[test]
    fn shares_wildcards_but_distinguishes_presence_and_leading_substrings() {
        let full = format!("(cn={})", "a*".repeat(MAX_WILDCARDS));
        assert_eq!(validate_filter(&full), Ok(()));
        assert_eq!(
            validate_filter(&format!("(&{full}(mail=*))")),
            Err(TooManyWildcards)
        );
        let leading = "(cn=*a)".repeat(MAX_LEADING_WILDCARDS);
        assert_eq!(validate_filter(&format!("(|{leading}(cn=*))")), Ok(()));
        assert_eq!(
            validate_filter(&format!("(|{leading}(!(mail=*b*)))")),
            Err(TooManyLeadingWildcards)
        );
        for value in ["**", "***a", "a**b", "a**", r"\2a**\2a"] {
            assert_eq!(
                validate_filter(&format!("(cn={value})")),
                Err(ConsecutiveWildcards)
            );
        }
    }

    #[test]
    fn limits_encoded_filter_and_combined_decoded_literal_bytes() {
        let part = r"\c3\a9".repeat(MAX_ASSERTION_BYTES / 2);
        assert_eq!(validate_filter(&format!("(cn={part})")), Ok(()));
        for tail in ["*x", "x"] {
            assert_eq!(
                validate_filter(&format!("(cn={part}{tail})")),
                Err(AssertionTooLong)
            );
        }
        let prefix = format!("(&(cn={part})(sn={part})(mail=");
        let left = MAX_FILTER_BYTES - prefix.len() - 2;
        let input = format!(
            "{prefix}{}{}))",
            r"\61".repeat(left / 3),
            "x".repeat(left % 3)
        );
        assert_eq!(input.len(), MAX_FILTER_BYTES);
        assert_eq!(validate_filter(&input), Ok(()));
        assert_eq!(validate_filter(&format!("{input}x")), Err(TooLong));
    }

    #[test]
    fn rejects_partial_escapes_and_invalid_utf8_per_fragment() {
        for value in [r"\", r"\a", r"\0z", r"\*a", r"\()", r"\+1", r"\2*a"] {
            assert!(validate_filter(&format!("(cn={value})")).is_err());
        }
        for value in [r"\ff", r"\c3*\a9", r"\c0\80", r"\ed\a0\80", r"\e2\80"] {
            assert_eq!(validate_filter(&format!("(cn={value})")), Err(InvalidText));
        }
    }

    #[test]
    fn rejects_controls_bidi_and_line_separators_raw_and_escaped() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain(['\u{061c}', '\u{200e}', '\u{200f}', '\u{feff}'])
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2066}'..='\u{206f}')
        {
            let escaped: String = c
                .encode_utf8(&mut [0; 4])
                .bytes()
                .map(|byte| format!(r"\{byte:02X}"))
                .collect();
            for value in [c.to_string(), escaped] {
                assert_eq!(
                    validate_filter(&format!("(cn=a*b{value}c)")),
                    Err(InvalidText)
                );
            }
        }
    }

    #[test]
    fn diagnostics_contain_only_categories() {
        let denied = validate_filter("(|(cn=private)(userPassword=hidden))");
        assert_eq!(format!("{denied:?}"), "Err(ForbiddenAttribute)");
        let malformed = validate_filter(r"(mail=private\xxhidden)");
        assert_eq!(format!("{malformed:?}"), "Err(InvalidEscape)");
    }
}
