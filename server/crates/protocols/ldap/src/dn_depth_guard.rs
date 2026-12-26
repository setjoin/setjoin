//! Structural limits for textual GAL distinguished names. This check neither
//! normalizes a name nor establishes directory scope or access.
#![forbid(unsafe_code)]

pub use crate::vlv_sort_plan::MAX_DN_BYTES;
use std::str::Chars;

pub const MAX_RDNS: usize = 32;
pub const MAX_AVAS_PER_RDN: usize = 4;
/// Shared across the whole DN. Each simple escape or hex octet costs one.
pub const MAX_ESCAPES: usize = 256;

// Only naming attributes, with their exact RFC 4519 numeric aliases.
const ALLOWED_ATTRIBUTES: &[(&str, &str)] = &[
    ("cn", "2.5.4.3"),
    ("ou", "2.5.4.11"),
    ("uid", "0.9.2342.19200300.100.1.1"),
    ("dc", "0.9.2342.19200300.100.1.25"),
];

/// No input text, including attribute names, is retained on failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnError {
    TooLong,
    TooDeep,
    TooManyAvas,
    TooManyEscapes,
    UnsupportedAttribute,
    InvalidSyntax,
    InvalidEscape,
    InvalidText,
    AllocationFailed,
}

/// Validate a complete non-root DN using the textual RFC 4514 profile of
/// the GAL schema validator. Empty assertions and BER hexstrings are refused.
/// Count each assertion before decoding its value, including repeated types.
pub fn validate_dn(dn: &str) -> Result<(), DnError> {
    if dn.len() > MAX_DN_BYTES {
        return Err(DnError::TooLong);
    }
    // Decoding only shrinks escapes. Reuse this one allocation for every AVA.
    let mut decoded = Vec::new();
    decoded
        .try_reserve_exact(dn.len())
        .map_err(|_| DnError::AllocationFailed)?;
    let mut input = dn.chars();
    let mut escapes_left = MAX_ESCAPES;
    for _ in 0..MAX_RDNS {
        let mut avas_left = MAX_AVAS_PER_RDN;
        loop {
            avas_left = avas_left.checked_sub(1).ok_or(DnError::TooManyAvas)?;
            let (name, rest) = input
                .as_str()
                .split_once('=')
                .ok_or(DnError::InvalidSyntax)?;
            if !ALLOWED_ATTRIBUTES
                .iter()
                .any(|&(key, oid)| name.eq_ignore_ascii_case(key) || name == oid)
            {
                return Err(DnError::UnsupportedAttribute);
            }
            input = rest.chars();
            match read_value(&mut input, &mut decoded, &mut escapes_left)? {
                Boundary::End => return Ok(()),
                _ if input.as_str().is_empty() => return Err(DnError::InvalidSyntax),
                Boundary::NextAva => continue,
                Boundary::NextRdn => break,
            }
        }
    }
    Err(DnError::TooDeep)
}

enum Boundary {
    NextAva,
    NextRdn,
    End,
}

fn read_value(
    input: &mut Chars<'_>,
    decoded: &mut Vec<u8>,
    escapes_left: &mut usize,
) -> Result<Boundary, DnError> {
    decoded.clear();
    let mut trailing_space = false;
    let boundary = loop {
        match input.next() {
            None => break Boundary::End,
            Some('+') => break Boundary::NextAva,
            Some(',') => break Boundary::NextRdn,
            Some(' ' | '#') if decoded.is_empty() => return Err(DnError::InvalidSyntax),
            Some('"' | ';' | '<' | '>') => return Err(DnError::InvalidSyntax),
            Some('\\') => {
                *escapes_left = escapes_left.checked_sub(1).ok_or(DnError::TooManyEscapes)?;
                decoded.push(escape(input).ok_or(DnError::InvalidEscape)?);
                trailing_space = false;
            }
            Some(c) => {
                decoded.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                trailing_space = c == ' ';
            }
        }
    };
    if decoded.is_empty() || trailing_space {
        return Err(DnError::InvalidSyntax);
    }
    // Validate each AVA separately so octets cannot span a separator.
    let value = std::str::from_utf8(decoded).map_err(|_| DnError::InvalidText)?;
    if value.trim().is_empty() || value.chars().any(forbidden) {
        return Err(DnError::InvalidText);
    }
    Ok(boundary)
}

fn escape(input: &mut Chars<'_>) -> Option<u8> {
    let first = input.next()?;
    if matches!(
        first,
        ' ' | '#' | '"' | '+' | ',' | ';' | '<' | '=' | '>' | '\\'
    ) {
        return u8::try_from(first).ok();
    }
    let high = first.to_digit(16)?;
    let low = input.next()?.to_digit(16)?;
    u8::try_from((high << 4) | low).ok()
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
    use super::{DnError::*, *};

    #[test]
    fn accepts_gal_names_and_exact_numeric_aliases() {
        for dn in [
            r"cN=Smith\, Ada+Uid=a\+b,oU=People,DC=example,dc=org",
            r"2.5.4.3=J\C3\b6rg+0.9.2342.19200300.100.1.1=jr,2.5.4.11=研发,0.9.2342.19200300.100.1.25=org",
            r#"cn=\#a\;b\<c\>d\"e\\f\=g"#,
            r"cn=\ Ada\ ,ou=\23Group\20",
            r"cn=a=b#c,uid=x\\00",
        ] {
            assert_eq!(validate_dn(dn), Ok(()));
        }
    }

    #[test]
    fn checks_every_attribute_without_trimming_or_normalizing() {
        for name in [
            "",
            " cn",
            "cn ",
            "cn;binary",
            "cñ",
            "c\0n",
            "cn\u{202e}",
            r"c\6e",
            "member",
            "objectClass",
            "2.5.4.03",
            "2.5.4.30",
            "2.5.4.999",
            "*",
        ] {
            for prefix in ["", "cn=a+", "cn=a,ou=b,"] {
                assert_eq!(
                    validate_dn(&format!("{prefix}{name}=value")),
                    Err(UnsupportedAttribute)
                );
            }
        }
    }

    #[test]
    fn rejects_incomplete_components_and_unescaped_specials() {
        for dn in [
            "",
            "cn",
            "cn=",
            "cn= x",
            "cn=x ",
            "cn=x ,ou=y",
            "cn=x+uid=",
            "cn=#040161",
            "cn=a;b",
            "cn=<a",
            "cn=a>",
            "cn=\"a\"",
            "cn=a,",
            "cn=a+",
            ",cn=x",
            "+cn=x",
            "cn=x,,ou=y",
            "cn=x++uid=y",
            "cn=x+,ou=y",
            "cn=x,+ou=y",
            "cn=x,ou,dc=y",
            r"cn=\20\ ",
            "ou=\u{a0}",
        ] {
            assert!(validate_dn(dn).is_err());
        }
    }

    #[test]
    fn enforces_wire_bytes_before_decoding() {
        let prefix = r"cn=\2B";
        let full = format!("{prefix}{}", "é".repeat((MAX_DN_BYTES - prefix.len()) / 2));
        assert_eq!(full.len(), MAX_DN_BYTES);
        assert_eq!(validate_dn(&full), Ok(()));
        assert_eq!(validate_dn(&format!("{full}x")), Err(TooLong));
        assert_eq!(validate_dn(&"=".repeat(MAX_DN_BYTES + 1)), Err(TooLong));
    }

    #[test]
    fn only_unescaped_commas_increase_depth() {
        let full = [r"ou=a\,b\2Cz+cn=c"; MAX_RDNS].join(",");
        assert_eq!(validate_dn(&full), Ok(()));
        assert_eq!(validate_dn(&format!("{full},")), Err(InvalidSyntax));
        assert_eq!(validate_dn(&format!(r"{full}\,")), Ok(()));
        assert_eq!(validate_dn(&format!(r"{full}\\,dc=x")), Err(TooDeep));
    }

    #[test]
    fn counts_repeated_avas_and_resets_only_at_rdn_boundaries() {
        let full = [r"cn=x\+y\2b"; MAX_AVAS_PER_RDN].join("+");
        assert_eq!(validate_dn(&format!("{full},{full}")), Ok(()));
        assert_eq!(validate_dn(&format!("{full}+")), Err(InvalidSyntax));
        assert_eq!(validate_dn(&format!(r"{full}\+")), Ok(()));
        for extra in [r"+cn=x", r"\\+uid=x", r"\,+2.5.4.3=x"] {
            assert_eq!(
                validate_dn(&format!("ou=a,{full}{extra}")),
                Err(TooManyAvas)
            );
        }
    }

    #[test]
    fn charges_simple_escapes_and_each_hex_octet_across_the_whole_dn() {
        for escape in [r"\,", r"\41"] {
            let part = escape.repeat(MAX_ESCAPES - 3);
            let full = format!(r"cn={part}+uid=\+,ou=\c3\A9");
            assert_eq!(validate_dn(&full), Ok(()));
            assert_eq!(validate_dn(&format!(r"{full}\+")), Err(TooManyEscapes));
            assert_eq!(validate_dn(&format!(r"{full},dc=\41")), Err(TooManyEscapes));
        }
    }

    #[test]
    fn malformed_escapes_and_utf8_fail_within_each_ava() {
        for value in [r"x\", r"\0", r"\fG", r"\z", r"\0+uid=y", r"\é"] {
            assert_eq!(validate_dn(&format!("cn={value}")), Err(InvalidEscape));
        }
        for value in [
            r"\ff",
            r"\c0\80",
            r"\ED\A0\80",
            r"\c3+uid=\a9",
            r"\c3,ou=\a9",
            r"\E2\80",
        ] {
            assert_eq!(validate_dn(&format!("cn={value}")), Err(InvalidText));
        }
    }

    #[test]
    fn rejects_raw_and_hex_encoded_controls_bidi_and_line_separators() {
        let forbidden_chars = ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain(['\u{061c}', '\u{200e}', '\u{200f}', '\u{feff}'])
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2066}'..='\u{206f}');
        for c in forbidden_chars {
            let escaped: String = c
                .encode_utf8(&mut [0; 4])
                .bytes()
                .map(|byte| format!(r"\{byte:02X}"))
                .collect();
            for value in [c.to_string(), escaped] {
                assert_eq!(
                    validate_dn(&format!("cn=ok,ou=a+uid=b{value}c")),
                    Err(InvalidText)
                );
            }
        }
    }

    #[test]
    fn errors_expose_only_the_category() {
        let err = validate_dn("cn=private+secret=hidden");
        assert_eq!(format!("{err:?}"), "Err(UnsupportedAttribute)");
        let err = validate_dn(r"cn=private\00hidden");
        assert_eq!(format!("{err:?}"), "Err(InvalidText)");
    }
}
