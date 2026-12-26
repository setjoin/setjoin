//! Admission of a single external Word hyperlink after XML attribute decoding.
//!
//! Pass the original target unchanged on success. This guard does no resolution,
//! network access or package editing. It does not grant permission to fetch a URL.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr};

/// UTF-8 bytes in the entire target, including the scheme and any escapes.
pub const MAX_TARGET_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HyperlinkScheme {
    Https,
    Http,
    Mailto,
}

/// Refusals never include the target or any embedded credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    TooLong,
    UnsupportedScheme,
    UnsafeCharacter,
    InvalidEscape,
    InvalidAuthority,
    InvalidMailbox,
    InvalidMailQuery,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX hyperlink refused ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Accept absolute HTTP(S) targets or a single mailto recipient with optional
/// subject and body. Hosts must be dotted ASCII names without IDN A-labels,
/// canonical IPv4 addresses or bracketed IPv6 addresses. Reject unspecified
/// and IPv4-mapped addresses and require decimal ports without leading zeros.
/// Unicode text is allowed in paths, queries and fragments. Use %20 for spaces.
pub fn validate_hyperlink_target(target: &str) -> Result<HyperlinkScheme, Error> {
    if target.len() > MAX_TARGET_BYTES {
        return Err(Error::TooLong);
    }
    if target.contains([' ', '"', '<', '>', '^', '`', '{', '|', '}'])
        || target.chars().any(unsafe_character)
    {
        return Err(Error::UnsafeCharacter);
    }
    let (scheme, rest) = target.split_once(':').ok_or(Error::UnsupportedScheme)?;
    let scheme = if scheme.eq_ignore_ascii_case("https") {
        HyperlinkScheme::Https
    } else if scheme.eq_ignore_ascii_case("http") {
        HyperlinkScheme::Http
    } else if scheme.eq_ignore_ascii_case("mailto") {
        HyperlinkScheme::Mailto
    } else {
        return Err(Error::UnsupportedScheme);
    };

    match scheme {
        HyperlinkScheme::Http | HyperlinkScheme::Https => {
            let authority = rest
                .strip_prefix("//")
                .and_then(|s| s.split(['/', '?', '#']).next())
                .ok_or(Error::InvalidAuthority)?;
            validate_authority(authority)?;
        }
        HyperlinkScheme::Mailto => validate_mailto(rest)?,
    }
    check_escapes(rest)?;
    Ok(scheme)
}

fn unsafe_character(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(
            c,
            '\\' | '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

// Inspect escapes without changing structural delimiters or returning a decoded
// URL. A decoded percent would permit a second layer of hidden escapes.
fn check_escapes(raw: &str) -> Result<(), Error> {
    if !raw.contains('%') {
        return Ok(());
    }
    let mut decoded = Vec::new();
    decoded.try_reserve(raw.len()).map_err(|_| Error::TooLong)?;
    let mut remaining = raw;
    while let Some((plain, escape)) = remaining.split_once('%') {
        let (hex, tail) = escape.split_at_checked(2).ok_or(Error::InvalidEscape)?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) || hex == "25" {
            return Err(Error::InvalidEscape);
        }
        decoded.extend_from_slice(plain.as_bytes());
        decoded.push(u8::from_str_radix(hex, 16).map_err(|_| Error::InvalidEscape)?);
        remaining = tail;
    }
    decoded.extend_from_slice(remaining.as_bytes());
    let text = std::str::from_utf8(&decoded).map_err(|_| Error::InvalidEscape)?;
    if text.chars().any(unsafe_character) {
        return Err(Error::UnsafeCharacter);
    }
    Ok(())
}

fn validate_authority(authority: &str) -> Result<(), Error> {
    // Never decode or normalize an authority. This also excludes encoded
    // userinfo, alternate separators and percent-encoded IDN labels.
    if authority.contains(['@', '%']) {
        return Err(Error::InvalidAuthority);
    }
    let port = if let Some(literal) = authority.strip_prefix('[') {
        let (host, suffix) = literal.split_once(']').ok_or(Error::InvalidAuthority)?;
        let address = host
            .parse::<Ipv6Addr>()
            .map_err(|_| Error::InvalidAuthority)?;
        if address.is_unspecified() || address.to_ipv4_mapped().is_some() {
            return Err(Error::InvalidAuthority);
        }
        if suffix.is_empty() {
            return Ok(());
        }
        suffix.strip_prefix(':').ok_or(Error::InvalidAuthority)?
    } else {
        let mut parts = authority.splitn(2, ':');
        let host = parts.next().ok_or(Error::InvalidAuthority)?;
        if !valid_domain(host) {
            let address = host
                .parse::<Ipv4Addr>()
                .map_err(|_| Error::InvalidAuthority)?;
            if address.is_unspecified() {
                return Err(Error::InvalidAuthority);
            }
        }
        let Some(port) = parts.next() else {
            return Ok(());
        };
        port
    };
    if port.len() > 5
        || port.starts_with('0')
        || !port.bytes().all(|b| b.is_ascii_digit())
        || port.parse::<u16>().is_err()
    {
        return Err(Error::InvalidAuthority);
    }
    Ok(())
}

fn valid_domain(host: &str) -> bool {
    // Require a named suffix to avoid ambiguous legacy numeric address forms.
    host.len() <= 253
        && host.rsplit_once('.').is_some_and(|(_, suffix)| {
            suffix.len() >= 2 && suffix.bytes().all(|b| b.is_ascii_alphabetic())
        })
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !label
                    .get(..4)
                    .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn validate_mailto(rest: &str) -> Result<(), Error> {
    let mut parts = rest.splitn(2, '?');
    let address = parts.next().ok_or(Error::InvalidMailbox)?;
    let (local, domain) = address.split_once('@').ok_or(Error::InvalidMailbox)?;
    if address.len() > 254
        || local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'))
        })
        || !valid_domain(domain)
    {
        return Err(Error::InvalidMailbox);
    }
    if let Some(query) = parts.next() {
        let mut subject = false;
        let mut body = false;
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').ok_or(Error::InvalidMailQuery)?;
            if value.contains('#') {
                return Err(Error::InvalidMailQuery);
            }
            if key.eq_ignore_ascii_case("subject") && !subject {
                subject = true;
            } else if key.eq_ignore_ascii_case("body") && !body {
                body = true;
            } else {
                return Err(Error::InvalidMailQuery);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{validate_hyperlink_target as validate, Error, HyperlinkScheme, MAX_TARGET_BYTES};

    #[test]
    fn accepts_absolute_targets_and_preserves_component_boundaries() {
        for (target, scheme) in [
            ("https://example.test", HyperlinkScheme::Https),
            ("https://example.eu:1", HyperlinkScheme::Https),
            (
                "HtTp://docs.example.test:8080/a@b?q=x#top",
                HyperlinkScheme::Http,
            ),
            (
                "HTTPS://example.test/合同%20%E2%82%AC",
                HyperlinkScheme::Https,
            ),
            (
                "https://example.test?to=a@example.test",
                HyperlinkScheme::Https,
            ),
            ("https://192.0.2.1#part", HyperlinkScheme::Https),
            ("http://[2001:db8::1]:65535/", HyperlinkScheme::Http),
            ("mailto:editor@example.test", HyperlinkScheme::Mailto),
            (
                "MaIlTo:a.b+doc@example.test?subject=Part%201&body=合同",
                HyperlinkScheme::Mailto,
            ),
        ] {
            assert_eq!(validate(target), Ok(scheme), "{target:?}");
        }
    }

    #[test]
    fn refuses_relative_links_unc_and_other_schemes_without_repair() {
        for target in [
            "",
            "#bookmark",
            "../part",
            "//server/share",
            r"\\server\share",
            r"\\?\UNC\server\share",
            r"\\server@SSL\DavWWWRoot\doc",
            r"https:\\server\share",
            r"https://example.test\share",
            "https:////server/share",
            "https://example.test/%5C%5cserver",
            "https://example.test/%255c",
            "file://server/share",
            "FiLe:///doc",
            "smb://server/share",
            "JaVaScRiPt:void(0)",
            "vbscript:run",
            "data:text/plain,abc",
            "mhtml:http://example.test",
            "ftp://example.test",
            "ms-word:ofe|u|https://example.test",
            " https://example.test",
            "https://example.test ",
            "https%3A//example.test",
        ] {
            assert!(validate(target).is_err(), "{target:?}");
        }
    }

    #[test]
    fn refuses_userinfo_ambiguous_hosts_and_invalid_ports() {
        for rest in [
            "",
            "/example.test",
            "//",
            "///example.test",
            "//?q",
            "//#anchor",
            "//user@example.test",
            "//user:info@example.test",
            "//@example.test",
            "//example.test%40other.test",
            "//example.test%2f@other.test",
            "//example.test%5cother.test",
            "//example..test",
            "//-bad.test",
            "//bad-.test",
            "//example.x",
            "//0.0.0.0",
            "//[::]",
            "//[0:0:0:0:0:0:0:0]:443",
            "//[::ffff:192.0.2.1]",
            "//[::FFFF:c000:201]:80",
            "//192.0.2.999",
            "//[2001:db8::1]extra",
            "//[broken]",
            "//2001:db8::1",
            "//example.test:",
            "//example.test:+80",
            "//example.test:0",
            "//example.test:0443",
            "//[2001:db8::1]:080",
            "//example.test:65536",
            "//example.test:80:90",
        ] {
            assert_eq!(
                validate(&format!("https:{rest}")),
                Err(Error::InvalidAuthority),
                "{rest:?}"
            );
        }
        let long_label = "x".repeat(64);
        assert_eq!(
            validate(&format!("http://{long_label}.test")),
            Err(Error::InvalidAuthority)
        );
    }

    #[test]
    fn refuses_idn_labels_in_web_and_mail_targets() {
        for host in [
            "ex\u{0430}mple.test",
            "example\u{3002}test",
            "xn--pple-43d.test",
            "docs.XN--bcher-kva.test",
            "example.xn--p1ai",
            "%78n--pple-43d.test",
            "ex%D0%B0mple.test",
        ] {
            assert_eq!(
                validate(&format!("https://{host}/")),
                Err(Error::InvalidAuthority)
            );
            assert_eq!(
                validate(&format!("mailto:a@{host}")),
                Err(Error::InvalidMailbox)
            );
        }
    }

    #[test]
    fn refuses_raw_and_escaped_controls_and_bidi_formatting() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{034f}', '\u{061c}', '\u{180e}', '\u{200b}', '\u{200e}', '\u{200f}', '\u{2028}',
                '\u{2029}', '\u{feff}',
            ])
            .chain('\u{202a}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}')
            .chain('\u{e0000}'..='\u{e007f}')
        {
            let encoded: String = c.to_string().bytes().map(|b| format!("%{b:02X}")).collect();
            for text in [c.to_string(), encoded] {
                let target = format!("https://example.test/a{text}b");
                assert_eq!(validate(&target), Err(Error::UnsafeCharacter), "{target:?}");
            }
        }
    }

    #[test]
    fn refuses_malformed_and_nested_escapes() {
        for suffix in [
            "%",
            "%0",
            "%+1",
            "%xy",
            "%字",
            "%FF",
            "%C0%80",
            "%250a",
            "%25E2%2580%25AE",
        ] {
            assert_eq!(
                validate(&format!("https://example.test/{suffix}")),
                Err(Error::InvalidEscape)
            );
        }
    }

    #[test]
    fn mailto_requires_one_mailbox_and_only_safe_fields() {
        for rest in [
            "",
            "//a@example.test",
            "a",
            "@example.test",
            "a@",
            "a@example.x",
            "a@b@example.test",
            "a:b@example.test",
            "a..b@example.test",
            "a@example.test/path",
            "a@example.test,b@example.test",
            "a@example.test?attach=//server/share",
            "a@example.test?bcc=b@example.test",
            "a@example.test?subject=x&Subject=y",
            "a@example.test?subject=x%0d%0ABcc:b@example.test",
            "a@example.test?body=%E2%80%AE",
        ] {
            assert!(validate(&format!("mailto:{rest}")).is_err(), "{rest:?}");
        }
    }

    #[test]
    fn bounds_utf8_bytes_before_parsing() {
        let prefix = "https://example.test/字";
        let exact = format!("{prefix}{}", "x".repeat(MAX_TARGET_BYTES - prefix.len()));
        assert_eq!(validate(&exact), Ok(HyperlinkScheme::Https));
        assert_eq!(validate(&format!("{exact}x")), Err(Error::TooLong));
        assert_eq!(
            validate(&" ".repeat(MAX_TARGET_BYTES + 1)),
            Err(Error::TooLong)
        );
    }
}
