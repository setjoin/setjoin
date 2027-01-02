//! Validate one GAL sync projection before mapping or redaction. Pass all
//! values together, before deduplication. Syntax grants no directory access.
#![forbid(unsafe_code)]

use crate::ad_schema_map::{
    map_ad_attributes, AdAttributes, MapError, MAX_LEGACY_DN_BYTES, MAX_PROXY_ADDRESSES,
    MAX_SMTP_BYTES,
};
use crate::address_list_eval::MAX_LITERAL_BYTES;
use crate::control_allowlist::{numeric_oid, MAX_OID_BYTES};
use crate::vlv_sort_plan::MAX_DN_BYTES;
use ldap3_proto::proto::LdapPartialAttribute;
use std::collections::BTreeSet;

pub const MAX_ATTRIBUTES: usize = 128;
pub const MAX_VALUES: usize = 256;
pub const MAX_TOTAL_VALUE_BYTES: usize = 64 * 1024;
const MAX_PROXY_BYTES: usize = MAX_LEGACY_DN_BYTES + "X500:".len();

/// Errors never include directory values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidationError {
    LimitExceeded,
    InvalidOid,
    UnsupportedAttribute,
    DuplicateAttribute,
    InvalidCardinality,
    InvalidUtf8,
    InvalidText,
    InvalidDn,
    InvalidProxyPrefix,
    Address(MapError),
}

#[derive(Clone, Copy)]
enum Syntax {
    Text,
    SingleText,
    ObjectClass,
    Dn,
    Membership,
    Mail,
    Proxies,
}

// Resolve numeric aliases before checking duplicates. Never treat an
// unknown attribute or an option such as ;binary as ordinary text.
const SCHEMA: &[(&str, &str, Syntax)] = &[
    ("objectClass", "2.5.4.0", Syntax::ObjectClass),
    ("cn", "2.5.4.3", Syntax::Text),
    ("sn", "2.5.4.4", Syntax::Text),
    ("o", "2.5.4.10", Syntax::Text),
    ("ou", "2.5.4.11", Syntax::Text),
    ("title", "2.5.4.12", Syntax::Text),
    ("physicalDeliveryOfficeName", "2.5.4.19", Syntax::Text),
    ("telephoneNumber", "2.5.4.20", Syntax::Text),
    ("member", "2.5.4.31", Syntax::Membership),
    ("givenName", "2.5.4.42", Syntax::Text),
    ("distinguishedName", "2.5.4.49", Syntax::Dn),
    ("mail", "0.9.2342.19200300.100.1.3", Syntax::Mail),
    ("manager", "0.9.2342.19200300.100.1.10", Syntax::Dn),
    ("displayName", "1.2.840.113556.1.2.13", Syntax::SingleText),
    ("department", "1.2.840.113556.1.2.141", Syntax::SingleText),
    ("memberOf", "1.2.840.113556.1.2.102", Syntax::Membership),
    ("proxyAddresses", "1.2.840.113556.1.2.210", Syntax::Proxies),
];

fn resolve(name: &str) -> Result<(&'static str, Syntax), ValidationError> {
    validate_oid(name)?;
    let name = match name {
        // The GAL uses office as a short name. inetOrgPerson and AD
        // assign different OIDs to the same displayName field.
        s if s.eq_ignore_ascii_case("office") => "physicalDeliveryOfficeName",
        "2.16.840.1.113730.3.1.241" => "displayName",
        _ => name,
    };
    SCHEMA
        .iter()
        .find(|(key, oid, _)| name.eq_ignore_ascii_case(key) || name == *oid)
        .map(|&(_, oid, syntax)| (oid, syntax))
        .ok_or(ValidationError::UnsupportedAttribute)
}

/// Validate the complete set of selected textual attributes for one entry.
/// Omit absent fields. A present proxyAddresses must have its own primary.
pub fn validate_attributes(attributes: &[LdapPartialAttribute]) -> Result<(), ValidationError> {
    use ValidationError::*;
    if attributes.len() > MAX_ATTRIBUTES {
        return Err(LimitExceeded);
    }
    if attributes.is_empty() {
        return Err(InvalidCardinality);
    }
    let mut seen = BTreeSet::new();
    let mut remaining = MAX_VALUES;
    let mut bytes = MAX_TOTAL_VALUE_BYTES;
    for attr in attributes {
        let (oid, syntax) = resolve(&attr.atype)?;
        if !seen.insert(oid) {
            return Err(DuplicateAttribute);
        }
        let count = attr.vals.len();
        remaining = remaining.checked_sub(count).ok_or(LimitExceeded)?;
        let single = matches!(syntax, Syntax::SingleText | Syntax::Dn | Syntax::Mail);
        if count == 0 || (single && count != 1) {
            return Err(InvalidCardinality);
        }
        let cap = match syntax {
            Syntax::Text | Syntax::SingleText => MAX_LITERAL_BYTES,
            Syntax::ObjectClass => MAX_OID_BYTES,
            Syntax::Dn | Syntax::Membership => MAX_DN_BYTES,
            Syntax::Mail => MAX_SMTP_BYTES,
            Syntax::Proxies if count > MAX_PROXY_ADDRESSES => return Err(LimitExceeded),
            Syntax::Proxies => MAX_PROXY_BYTES,
        };
        let mut proxies = Vec::new();
        for raw in &attr.vals {
            bytes = bytes.checked_sub(raw.len()).ok_or(LimitExceeded)?;
            if raw.len() > cap {
                return Err(LimitExceeded);
            }
            let value = text(raw)?;
            match syntax {
                Syntax::Text | Syntax::SingleText => {}
                Syntax::ObjectClass => validate_oid(value)?,
                Syntax::Dn | Syntax::Membership => validate_dn(value)?,
                Syntax::Mail => {
                    map_ad_attributes(AdAttributes {
                        mail: Some(value),
                        ..AdAttributes::default()
                    })
                    .map_err(Address)?;
                }
                Syntax::Proxies => match value.split_once(':') {
                    Some(("SMTP" | "smtp" | "SIP" | "sip" | "X500" | "x500", _)) => {
                        proxies.push(value)
                    }
                    _ => return Err(InvalidProxyPrefix),
                },
            }
        }
        if matches!(syntax, Syntax::Proxies) {
            // Leave mail unset so the mapper cannot supply a missing primary.
            map_ad_attributes(AdAttributes {
                proxy_addresses: &proxies,
                ..AdAttributes::default()
            })
            .map_err(Address)?;
        }
    }
    Ok(())
}

fn text(raw: &[u8]) -> Result<&str, ValidationError> {
    let value = std::str::from_utf8(raw).map_err(|_| ValidationError::InvalidUtf8)?;
    if value.trim().is_empty()
        || value.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{206f}' | '\u{feff}'
                )
        })
    {
        return Err(ValidationError::InvalidText);
    }
    Ok(value)
}

/// RFC 4512 oid = descr / numericoid. Check arcs as decimal strings so
/// integer overflow or alternate spellings cannot change their meaning.
pub fn validate_oid(oid: &str) -> Result<(), ValidationError> {
    if oid.len() > MAX_OID_BYTES {
        return Err(ValidationError::LimitExceeded);
    }
    let valid = if oid.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
        oid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    } else {
        numeric_oid(oid)
    };
    valid.then_some(()).ok_or(ValidationError::InvalidOid)
}

/// RFC 4514 textual GAL DNs. Require nonempty assertions, with no root DSE
/// or BER hexstring values. Decode escapes once, within each assertion, so
/// escaped delimiters stay data and escaped octets undergo the same checks.
pub fn validate_dn(dn: &str) -> Result<(), ValidationError> {
    use ValidationError::InvalidDn;
    if dn.len() > MAX_DN_BYTES {
        return Err(ValidationError::LimitExceeded);
    }
    let mut input = dn.chars();
    let mut decoded = Vec::with_capacity(dn.len());
    loop {
        let (key, rest) = input.as_str().split_once('=').ok_or(InvalidDn)?;
        validate_oid(key).map_err(|_| InvalidDn)?;
        input = rest.chars();
        decoded.clear();
        let mut trailing_space = false;
        loop {
            let next = input.next();
            match next {
                None | Some(',' | '+') => {
                    if decoded.is_empty() || trailing_space {
                        return Err(InvalidDn);
                    }
                    text(&decoded)?;
                    if next.is_none() {
                        return Ok(());
                    }
                    break;
                }
                Some(' ' | '#') if decoded.is_empty() => return Err(InvalidDn),
                Some('"' | ';' | '<' | '>') => return Err(InvalidDn),
                Some('\\') => {
                    decoded.push(escape(&mut input).ok_or(InvalidDn)?);
                    trailing_space = false;
                }
                Some(c) => {
                    decoded.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                    trailing_space = c == ' ';
                }
            }
        }
    }
}

fn escape(input: &mut std::str::Chars<'_>) -> Option<u8> {
    let c = input.next()?;
    if matches!(
        c,
        ' ' | '#' | '"' | '+' | ',' | ';' | '<' | '=' | '>' | '\\'
    ) {
        return u8::try_from(c).ok();
    }
    let high = c.to_digit(16)?;
    let low = input.next()?.to_digit(16)?;
    u8::try_from((high << 4) | low).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ValidationError::*;

    const PRIMARY: &str = "SMTP:ada@example.org";

    fn attr(name: &str, values: &[&str]) -> LdapPartialAttribute {
        LdapPartialAttribute {
            atype: name.into(),
            vals: values.iter().map(|s| s.as_bytes().to_vec()).collect(),
        }
    }

    #[test]
    fn accepts_a_complete_textual_projection() {
        let attrs = [
            attr("objectClass", &["top", "inetOrgPerson", "2.5.6.6"]),
            attr("2.5.4.3", &["李明"]),
            attr("displayNAME", &["ليلى"]),
            attr("office", &["North"]),
            attr("distinguishedName", &[r"CN=Li\, Ming,OU=People,DC=org"]),
            attr("memberOf", &["CN=Sales", "CN=Finance"]),
            attr("mail", &["ada@example.org"]),
            attr(
                "PrOxYAddresses",
                &[
                    "smtp:a+tag@example.org",
                    "X500:/o=Example/ou=Old Group/cn=Recipients/cn=Ada",
                    PRIMARY,
                    "SIP:ada@voice.example.org",
                ],
            ),
        ];
        assert_eq!(validate_attributes(&attrs), Ok(()));
    }

    #[test]
    fn oid_grammar_and_schema_admission_are_separate() {
        for valid in ["a", "X-1", "0.0", "1.2.840.113556.1.2.210"] {
            assert_eq!(validate_oid(valid), Ok(()));
        }
        for invalid in [
            "",
            "1",
            ".1",
            "1.",
            "1..2",
            "01.2",
            "1.02",
            "1.-1",
            "1.a",
            "2.５",
            " cn",
            "cn ",
            "cn_1",
            "-cn",
            "1cn",
            "mail;binary",
            "cn\0",
            "*",
        ] {
            assert_eq!(validate_oid(invalid), Err(InvalidOid), "{invalid:?}");
        }
        for name in ["unknown", "2.5.4.999", "objectSid"] {
            assert_eq!(
                validate_attributes(&[attr(name, &["a"])]),
                Err(UnsupportedAttribute)
            );
        }
        assert_eq!(
            validate_attributes(&[attr("objectClass", &["person", "1.02"])]),
            Err(InvalidOid)
        );
    }

    #[test]
    fn numeric_oids_require_valid_asn1_root_arcs() {
        for oid in ["0.39", "1.39.40", "2.40", "2.999999999999999999999"] {
            assert_eq!(validate_oid(oid), Ok(()), "{oid}");
        }
        for oid in ["3.0", "10.1", "0.40", "1.40.0", "1.256"] {
            assert_eq!(validate_oid(oid), Err(InvalidOid), "{oid}");
            assert_eq!(
                validate_attributes(&[attr("objectClass", &[oid])]),
                Err(InvalidOid)
            );
            assert_eq!(validate_dn(&format!("{oid}=Ada")), Err(InvalidDn));
        }
    }

    #[test]
    fn rejects_empty_and_ambiguous_sets() {
        assert_eq!(validate_attributes(&[]), Err(InvalidCardinality));
        for bad in [
            attr("cn", &[]),
            attr("displayName", &["Ada", "Bob"]),
            attr("2.16.840.1.113730.3.1.241", &["Ada", "Bob"]),
            attr("department", &["Sales", "Sales"]),
            attr("1.2.840.113556.1.2.141", &["Sales", "Finance"]),
            attr("mail", &["a@example.org", "b@example.org"]),
            attr("manager", &["cn=a", "cn=b"]),
        ] {
            assert_eq!(validate_attributes(&[bad]), Err(InvalidCardinality));
        }
        for other in ["PROXYADDRESSES", "1.2.840.113556.1.2.210"] {
            let attrs = [attr("proxyAddresses", &[PRIMARY]), attr(other, &[PRIMARY])];
            assert_eq!(validate_attributes(&attrs), Err(DuplicateAttribute));
        }
        for (name, alias) in [
            ("office", "2.5.4.19"),
            ("1.2.840.113556.1.2.13", "2.16.840.1.113730.3.1.241"),
        ] {
            let attrs = [attr(name, &["A"]), attr(alias, &["B"])];
            assert_eq!(validate_attributes(&attrs), Err(DuplicateAttribute));
        }
        assert_eq!(
            validate_attributes(&[attr("mail", &["smtp:ada@example.org"])]),
            Err(Address(MapError::InvalidMail))
        );
    }

    #[test]
    fn rejects_invalid_utf8_controls_and_bidi_even_after_a_valid_value() {
        for bytes in [vec![0xff], vec![0xc0, 0x80], vec![0xe2, 0x82]] {
            let mut bad = attr("cn", &["ok"]);
            bad.vals.push(bytes);
            assert_eq!(validate_attributes(&[bad]), Err(InvalidUtf8));
        }
        for value in [
            "",
            "  ",
            "\0",
            "a\r\nb",
            "a\u{7f}",
            "a\u{85}",
            "a\u{061c}",
            "a\u{200e}",
            "a\u{200f}",
            "a\u{2028}",
            "a\u{202a}",
            "a\u{202e}",
            "a\u{2066}",
            "a\u{2069}",
        ] {
            assert_eq!(
                validate_attributes(&[attr("displayName", &[value])]),
                Err(InvalidText),
                "{value:?}"
            );
        }
        assert_eq!(
            validate_attributes(&[attr("proxyAddresses", &[PRIMARY, "smtp:a\u{202e}@b"])]),
            Err(InvalidText)
        );
    }

    #[test]
    fn dn_escapes_are_data_and_are_decoded_once() {
        for dn in [
            r"cn=Smith\, Ada+uid=a\+b,ou=People,dc=example,dc=org",
            r#"2.5.4.3=\#a\;b\<c\>d\"e\\f\=g"#,
            r"cn=\ Ada\ ,ou=\23Group\20",
            r"cn=J\C3\b6rg\2C X,ou=研发",
            r"cn=x\\00",
        ] {
            assert_eq!(validate_dn(dn), Ok(()), "{dn:?}");
        }
    }

    #[test]
    fn rejects_malformed_and_disguised_dn_values() {
        for dn in [
            "",
            "cn",
            "=Ada",
            "cn=",
            "cn= Ada",
            "cn=Ada ",
            "cn=#040161",
            "cn=a;ou=b",
            "cn=a<b",
            "cn=a>b",
            "cn=\"Ada\"",
            "cn=a,",
            "cn=a+",
            "cn=a,,dc=x",
            "cn=a+b",
            "cn=a, ou=b",
            "1.02=a",
            "cn=a\\",
            r"cn=a\0",
            r"cn=a\0G",
            r"cn=a\z",
            "cn=a\u{2067}",
            r"cn=a\00",
            r"cn=a\0A",
            r"cn=a\C2\85",
            r"cn=a\E2\80\AE",
            r"cn=a\E2\81\A9",
            r"cn=a\ff",
            r"cn=a\C0\80",
            r"cn=a\C3+sn=\A9",
        ] {
            assert!(validate_dn(dn).is_err(), "{dn:?}");
            assert!(validate_attributes(&[attr("memberOf", &["cn=ok", dn])]).is_err());
        }
    }

    #[test]
    fn proxy_set_needs_exactly_one_explicit_primary() {
        let attrs = [
            attr("mail", &["ada@example.org"]),
            attr(
                "proxyAddresses",
                &["smtp:ada@example.org", "SIP:a@example.org"],
            ),
        ];
        assert_eq!(
            validate_attributes(&attrs),
            Err(Address(MapError::MissingPrimary))
        );
        for second in [PRIMARY, "SMTP:b@example.org"] {
            assert_eq!(
                validate_attributes(&[attr("proxyAddresses", &[PRIMARY, second])]),
                Err(Address(MapError::DuplicatePrimary))
            );
        }
    }

    #[test]
    fn validates_both_prefix_case_and_payload() {
        let proxies = [
            PRIMARY,
            "x500:/o=Example/ou=Group/cn=Ada",
            "X500:/o=x/cn=y",
            "sip:a@example.org",
        ];
        assert_eq!(
            validate_attributes(&[attr("proxyAddresses", &proxies)]),
            Ok(())
        );
        for value in [
            "X500x:/o=Example/ou=Group/cn=Ada",
            "Sip:a@example.org",
            "Smtp:a@example.org",
            " SMTP:a@example.org",
            "SMTP :a@example.org",
            "a@example.org",
            "X400:a",
        ] {
            assert_eq!(
                validate_attributes(&[attr("proxyAddresses", &[PRIMARY, value])]),
                Err(InvalidProxyPrefix)
            );
        }
        for value in [
            "smtp:",
            "smtp:a..b@example.org",
            "SIP:a@@b",
            "sip:a@@b",
            "x500:cn=a",
            "X500:cn=a",
            "X500:/o=x//cn=y",
        ] {
            assert_eq!(
                validate_attributes(&[attr("proxyAddresses", &[PRIMARY, value])]),
                Err(Address(MapError::InvalidProxy))
            );
        }
    }

    #[test]
    fn byte_caps_include_raw_utf8_and_escapes() {
        let oid = format!("{:1<MAX_OID_BYTES$}", "2.");
        assert_eq!(validate_oid(&oid), Ok(()));
        assert_eq!(validate_oid(&format!("{oid}1")), Err(LimitExceeded));
        let dn = format!("{:x<MAX_DN_BYTES$}", r"cn=\20");
        assert_eq!(validate_dn(&dn), Ok(()));
        assert_eq!(validate_dn(&format!("{dn}x")), Err(LimitExceeded));
        for (name, value) in [
            ("cn", "é".repeat(MAX_LITERAL_BYTES / 2)),
            (
                "proxyAddresses",
                format!("{:x<MAX_PROXY_BYTES$}", "X500:/o=x/ou=y/cn="),
            ),
        ] {
            let mut a = attr(name, &[&value]);
            if name == "proxyAddresses" {
                a.vals.push(PRIMARY.as_bytes().to_vec());
            }
            assert_eq!(validate_attributes(std::slice::from_ref(&a)), Ok(()));
            a.vals[0].push(b'x');
            assert_eq!(validate_attributes(&[a]), Err(LimitExceeded));
        }
    }

    #[test]
    fn budgets_count_all_values_before_deduplication() {
        let many = vec![attr("cn", &["A"]); MAX_ATTRIBUTES + 1];
        assert_eq!(validate_attributes(&many), Err(LimitExceeded));
        let mut a = attr(
            "proxyAddresses",
            &["smtp:a@example.org"; MAX_PROXY_ADDRESSES - 1],
        );
        a.vals.push(PRIMARY.as_bytes().to_vec());
        assert_eq!(validate_attributes(std::slice::from_ref(&a)), Ok(()));
        a.vals.push(b"smtp:b@example.org".to_vec());
        assert_eq!(validate_attributes(&[a]), Err(LimitExceeded));

        let full = attr("memberOf", &["cn=x"; MAX_VALUES]);
        assert_eq!(validate_attributes(std::slice::from_ref(&full)), Ok(()));
        assert_eq!(
            validate_attributes(&[full, attr("cn", &["A"])]),
            Err(LimitExceeded)
        );
        let dn = format!("{:x<MAX_DN_BYTES$}", "cn=");
        let full = attr(
            "memberOf",
            &[dn.as_str(); MAX_TOTAL_VALUE_BYTES / MAX_DN_BYTES],
        );
        assert_eq!(validate_attributes(std::slice::from_ref(&full)), Ok(()));
        assert_eq!(
            validate_attributes(&[full, attr("cn", &["A"])]),
            Err(LimitExceeded)
        );
    }
}
