//! Offline admission for one decoded mail link. Only absolute HTTP(S) URLs
//! are eligible. The caller supplies trusted delivery scope and must hold
//! the link on rejection. Click-time scanning remains authoritative.
#![forbid(unsafe_code)]

use crate::http::link_protect::TokenKeys;
use base64::{engine::general_purpose::URL_SAFE, Engine as _};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;
use url::{Host, Url};

/// Applies to both the input and the serialized destination.
pub const MAX_URL_BYTES: usize = 2048;
const MAX_MESSAGE_ID_BYTES: usize = 998;
const MAX_DECODE_PASSES: usize = 3;
const LINK_PREFIX: &str = "/link-protect?token=";
const LIFETIME_SECONDS: i64 = 30 * 86_400;

/// Fixed codes only. Neither destinations nor signing inputs belong in errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RewriteError {
    InvalidScope,
    TooLong,
    InvalidUrl,
    UnsafeScheme,
    UserInfo,
    UnsafeHost,
    UnsafeCharacter,
    AlreadyWrapped,
    EncodingFailed,
}

impl fmt::Display for RewriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for RewriteError {}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

// A deliberately narrow IDN profile. Permit Latin-1 letters or a single
// East Asian script per label. Reject whole-script Cyrillic/Greek lookalikes
// as well as mixed labels. Check the decoded spelling even for ASCII input.
fn allowed_idn(label: &str) -> bool {
    if label.starts_with('-') || label.ends_with('-') {
        return false;
    }
    let mut script = None;
    for c in label.chars() {
        let current = match c {
            '0'..='9' | '-' => continue,
            'a'..='z' | 'à'..='ö' | 'ø'..='ÿ' | 'ß' => "Latin",
            '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}' => "Han",
            '\u{3041}'..='\u{3096}' => "Hiragana",
            '\u{30a1}'..='\u{30fa}' => "Katakana",
            '\u{ac00}'..='\u{d7a3}' => "Hangul",
            _ => return false,
        };
        if script.replace(current).is_some_and(|old| old != current) {
            return false;
        }
    }
    script.is_some() && !label.is_ascii()
}

fn validate_host(raw: &str, url: &Url) -> Result<(), RewriteError> {
    let Ok(Host::Domain(host)) = Host::parse(raw) else {
        return Err(RewriteError::UnsafeHost);
    };
    if url.domain() != Some(host.as_str()) || host.len() > 253 || !host.contains('.') {
        return Err(RewriteError::UnsafeHost);
    }
    for label in host.split('.') {
        if !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || (label.starts_with("xn--") && !allowed_idn(&url::quirks::domain_to_unicode(label)))
        {
            return Err(RewriteError::UnsafeHost);
        }
    }
    // Disallow IDNA compatibility folds (including alternate separators)
    // which would discard or replace characters in the supplied authority.
    if !raw.is_ascii() {
        let unicode = url::quirks::domain_to_unicode(&host);
        if unicode.is_ascii() || raw.to_lowercase() != unicode {
            return Err(RewriteError::UnsafeHost);
        }
    }
    Ok(())
}

fn wrapper_marker(text: &str) -> bool {
    // Check DNS labels and path segments, including those of embedded
    // links. A bare search term in a query is not a redirect endpoint.
    text.split('/').skip(1).any(|segment| {
        let name = segment
            .split(['?', '#', ':', ';', '&', '='])
            .next()
            .unwrap_or_default();
        name.split('.').any(|part| {
            [
                "link-protect",
                "safelinks",
                "safe-links",
                "safelink",
                "safe-link",
            ]
            .iter()
            .any(|marker| part.eq_ignore_ascii_case(marker))
        })
    })
}

// Inspect successively decoded views without changing the destination's
// reserved delimiters, query order, plus signs or fragment. Only the wire
// spelling must have valid escapes, since %25 can denote a literal percent.
fn inspect_escapes(raw: &str) -> Result<(), RewriteError> {
    let mut view = std::borrow::Cow::Borrowed(raw);
    for pass in 0..=MAX_DECODE_PASSES {
        if view.chars().any(|c| forbidden(c) || c == '\\') {
            return Err(RewriteError::UnsafeCharacter);
        }
        if wrapper_marker(&view) {
            return Err(RewriteError::AlreadyWrapped);
        }
        if !view.contains('%') {
            return Ok(());
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve(view.len())
            .map_err(|_| RewriteError::EncodingFailed)?;
        let mut parts = view.split('%');
        if let Some(first) = parts.next() {
            bytes.extend_from_slice(first.as_bytes());
        }
        for part in parts {
            let escape = part
                .split_at_checked(2)
                .filter(|(digits, _)| digits.bytes().all(|b| b.is_ascii_hexdigit()));
            if let Some((digits, rest)) = escape {
                bytes.push(u8::from_str_radix(digits, 16).map_err(|_| RewriteError::InvalidUrl)?);
                bytes.extend_from_slice(rest.as_bytes());
            } else if pass == 0 {
                return Err(RewriteError::InvalidUrl);
            } else {
                bytes.push(b'%');
                bytes.extend_from_slice(part.as_bytes());
            }
        }
        if bytes.len() == view.len() {
            return Ok(());
        }
        view = std::borrow::Cow::Owned(
            String::from_utf8(bytes).map_err(|_| RewriteError::InvalidUrl)?,
        );
    }
    Err(RewriteError::InvalidUrl)
}

/// Return the canonical destination. Treat the successful value as sensitive.
pub fn inspect_url(raw: &str) -> Result<Url, RewriteError> {
    if raw.len() > MAX_URL_BYTES {
        return Err(RewriteError::TooLong);
    }
    if raw.chars().any(char::is_whitespace) {
        return Err(RewriteError::UnsafeCharacter);
    }
    inspect_escapes(raw)?;
    let (scheme, rest) = raw.split_once("://").ok_or(RewriteError::UnsafeScheme)?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(RewriteError::UnsafeScheme);
    }
    // Check the original authority before WHATWG parsing can repair an
    // empty host, discard empty credentials or unescape a host delimiter.
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .ok_or(RewriteError::InvalidUrl)?;
    if authority.contains('@') {
        return Err(RewriteError::UserInfo);
    }
    if authority.is_empty() || authority.contains('%') {
        return Err(RewriteError::UnsafeHost);
    }
    let host = match authority.split_once(':') {
        Some((host, port)) => {
            if !port.bytes().all(|b| b.is_ascii_digit()) || !matches!(port.parse::<u16>(), Ok(1..))
            {
                return Err(RewriteError::InvalidUrl);
            }
            host
        }
        None => authority,
    };
    let url = Url::parse(raw).map_err(|_| RewriteError::InvalidUrl)?;
    if url.as_str().len() > MAX_URL_BYTES {
        return Err(RewriteError::TooLong);
    }
    validate_host(host, &url)?;
    if wrapper_marker(url.as_str()) {
        return Err(RewriteError::AlreadyWrapped);
    }
    Ok(url)
}

/// Trusted inbound delivery metadata for the existing link-protect verifier.
pub struct Delivery<'a> {
    pub keys: &'a TokenKeys,
    pub mailbox: i64,
    pub message_id: &'a str,
    pub now: i64,
}

#[derive(serde::Serialize)]
struct Claims<'a> {
    u: &'a str,
    m: &'a str,
    b: i64,
    e: i64,
}

/// Sign the canonical URL using the SMTP 30-day lifetime. Returns a
/// root-relative link for the trusted mail origin. Tokens are sensitive.
pub fn rewrite_url(raw: &str, delivery: &Delivery<'_>) -> Result<String, RewriteError> {
    let key = delivery.keys.current_key();
    if delivery.keys.version < 1
        || key.len() != 32
        || delivery.mailbox <= 0
        || delivery.now < 0
        || delivery.message_id.len() > MAX_MESSAGE_ID_BYTES
        || delivery.message_id.trim().is_empty()
        || delivery.message_id.chars().any(forbidden)
    {
        return Err(RewriteError::InvalidScope);
    }
    let expires = delivery
        .now
        .checked_add(LIFETIME_SECONDS)
        .ok_or(RewriteError::InvalidScope)?;
    let url = inspect_url(raw)?;
    let claims = Claims {
        u: url.as_str(),
        m: delivery.message_id,
        b: delivery.mailbox,
        e: expires,
    };
    // Control characters were refused, so JSON escaping at most doubles
    // the strings. The remaining fields fit two i64s and fixed syntax.
    let mut json = Vec::new();
    json.try_reserve(2 * (MAX_URL_BYTES + MAX_MESSAGE_ID_BYTES) + 80)
        .map_err(|_| RewriteError::EncodingFailed)?;
    serde_json::to_writer(&mut json, &claims).map_err(|_| RewriteError::EncodingFailed)?;
    let capacity = base64::encoded_len(json.len(), true)
        .and_then(|size| size.checked_add(LINK_PREFIX.len() + 1 + 44))
        .ok_or(RewriteError::EncodingFailed)?;
    let mut link = String::new();
    link.try_reserve(capacity)
        .map_err(|_| RewriteError::EncodingFailed)?;
    link.push_str(LINK_PREFIX);
    URL_SAFE.encode_string(json, &mut link);
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| RewriteError::InvalidScope)?;
    let payload = link
        .strip_prefix(LINK_PREFIX)
        .ok_or(RewriteError::EncodingFailed)?;
    mac.update(payload.as_bytes());
    link.push('.');
    URL_SAFE.encode_string(mac.finalize().into_bytes(), &mut link);
    Ok(link)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::link_protect::verify_token;

    fn delivery(keys: &TokenKeys) -> Delivery<'_> {
        Delivery {
            keys,
            mailbox: 42,
            message_id: "<message@example.org>",
            now: 100,
        }
    }

    #[test]
    fn canonicalizes_without_reinterpreting_path_query_or_fragment() {
        for (input, canonical) in [
            ("HTTP://EXAMPLE.ORG:80", "http://example.org/"),
            (
                "https://example.org/?q=safelinks",
                "https://example.org/?q=safelinks",
            ),
            (
                "HTTPS://ExAmple.Org:443/a/../b/@me?q=a+b&x=%2F&x=%25#part",
                "https://example.org/b/@me?q=a+b&x=%2F&x=%25#part",
            ),
            (
                "https://example.org:8443/é",
                "https://example.org:8443/%C3%A9",
            ),
            ("https://bücher.example", "https://xn--bcher-kva.example/"),
            ("https://例子.测试/", "https://xn--fsqu00a.xn--0zwm56d/"),
        ] {
            let url = inspect_url(input).unwrap();
            assert_eq!(url.as_str(), canonical);
            assert_eq!(inspect_url(canonical), Ok(url));
        }
    }

    #[test]
    fn rejects_unsafe_schemes_relative_urls_and_parser_repairs() {
        for raw in [
            "JaVaScRiPt:alert(1)",
            "data:text/html,hi",
            "file:///example.org",
            "vbscript://example.org/",
            "ftp://example.org",
            "//example.org",
            "https:example.org",
            "https:///example.org",
            " https://example.org",
            "https://example.org ",
            "https://example.org\\@other.org",
            "https://example.org:",
            "https://example.org:0",
            "https://example.org:65536",
            "https://example.org/%",
            "https://example.org/%2G",
            "https://example.org/%FF",
        ] {
            assert!(inspect_url(raw).is_err());
        }
    }

    #[test]
    fn rejects_credentials_including_empty_and_encoded_authorities() {
        for authority in [
            "example.org@other.org",
            "@example.org",
            ":@example.org",
            "a:b@example.org",
            "a@@example.org",
            "example.org%40other.org",
            "%65xample.org",
        ] {
            assert!(inspect_url(&format!("https://{authority}/")).is_err());
        }
    }

    #[test]
    fn requires_dns_names_and_checks_unicode_and_ascii_idn_spellings() {
        for host in [
            "localhost",
            "example.",
            ".example.org",
            "a..org",
            "a_b.org",
            "-a.org",
            "a-.org",
            "192.0.2.1",
            "[2001:db8::1]",
            "3221225985",
            "0xc0000201",
            "0xc0.0x00.0x02.0x01",
            "0300.0000.0002.0001",
            "192.513",
            "xn--.example",
            "xn--a.example",
            "p\u{0430}ypal.example",
            "xn--pypal-4ve.example",
            "xn--80ak6aa92e.example",
            "p\u{03bf}st.example",
            "a例.example",
            "ｅxample.org",
            "\u{212a}ey.example",
            "example\u{3002}org",
        ] {
            assert!(inspect_url(&format!("https://{host}/")).is_err());
        }
        let label = "a".repeat(63);
        assert!(inspect_url(&format!("https://{label}.org")).is_ok());
        assert!(inspect_url(&format!("https://{label}a.org")).is_err());
        assert!(inspect_url(&format!("https://{label}.{label}.{label}.{label}")).is_err());
    }

    #[test]
    fn refuses_hidden_characters_before_and_after_decoding() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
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
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            assert!(inspect_url(&format!("https://exam{c}ple.org/")).is_err());
            assert!(inspect_url(&format!("https://example.org/?a={c}")).is_err());
            let encoded: String =
                url::form_urlencoded::byte_serialize(c.to_string().as_bytes()).collect();
            assert!(inspect_url(&format!("https://example.org/#{encoded}")).is_err());
        }
        for suffix in ["%250d%250a", "%5C", "%252525250a", "%E2%80%AE/.."] {
            assert!(inspect_url(&format!("https://example.org/{suffix}")).is_err());
        }
    }

    #[test]
    fn blocks_direct_nested_and_obfuscated_wrappers() {
        for raw in [
            "/link-protect?token=abc",
            "https://mail.example.org/./LINK-PROTECT?token=abc",
            "https://mail.example.org/%6cink%2dprotect?token=abc",
            "https://nam01.safelinks.protection.outlook.com/?url=abc",
            "https://example.org/?next=https://links.example.org/safe-link?url=abc",
            "https://example.org/?next=https%3A%2F%2Fmail.example.org%2Flink-protect%3Ftoken%3Dabc",
            "https://example.org/#https%253A%252F%252F%2573afelinks.example.org",
        ] {
            assert_eq!(inspect_url(raw), Err(RewriteError::AlreadyWrapped));
        }
    }

    #[test]
    fn caps_wire_and_canonical_bytes() {
        let prefix = "https://example.org/";
        let full = format!("{prefix}{}", "a".repeat(MAX_URL_BYTES - prefix.len()));
        assert!(inspect_url(&full).is_ok());
        assert_eq!(inspect_url(&format!("{full}a")), Err(RewriteError::TooLong));
        let expanded = format!("{prefix}{}", "é".repeat(MAX_URL_BYTES / 4));
        assert_eq!(inspect_url(&expanded), Err(RewriteError::TooLong));
    }

    #[test]
    fn existing_click_verifier_recovers_scoped_destination_once() {
        let keys = TokenKeys::from_derived(&[7; 32], &[], 1);
        let scope = delivery(&keys);
        let link = rewrite_url("HTTPS://Example.org:443/ok?x=1&y=2#part", &scope).unwrap();
        let token = link.strip_prefix("/link-protect?token=").unwrap();
        let claims = verify_token(token, &keys, scope.now).unwrap();
        assert_eq!(claims.url, "https://example.org/ok?x=1&y=2#part");
        assert_eq!(claims.mailbox, scope.mailbox);
        assert_eq!(claims.message_id, scope.message_id);
        assert_eq!(claims.expires, scope.now + 30 * 86_400);
        assert!(verify_token(token, &keys, claims.expires + 1).is_none());
        let other = TokenKeys::from_derived(&[8; 32], &[], 1);
        assert!(verify_token(token, &other, scope.now).is_none());
        for wrapped in [link.clone(), format!("https://mail.example.org{link}")] {
            assert_eq!(
                rewrite_url(&wrapped, &scope),
                Err(RewriteError::AlreadyWrapped)
            );
        }
    }

    #[test]
    fn largest_delivery_fields_round_trip_and_overflow_is_refused() {
        let keys = TokenKeys::from_derived(&[7; 32], &[], 1);
        let mut scope = delivery(&keys);
        scope.now = i64::MAX - LIFETIME_SECONDS;
        let message = "m".repeat(MAX_MESSAGE_ID_BYTES);
        scope.message_id = &message;
        let prefix = "https://example.org/";
        let raw = format!("{prefix}{}", "x".repeat(MAX_URL_BYTES - prefix.len()));
        let link = rewrite_url(&raw, &scope).unwrap();
        let claims =
            verify_token(link.strip_prefix(LINK_PREFIX).unwrap(), &keys, scope.now).unwrap();
        assert_eq!(claims.url, raw);
        assert_eq!(claims.message_id, message);
        assert_eq!(claims.expires, i64::MAX);
        let oversized = format!("{message}a");
        scope.message_id = &oversized;
        assert_eq!(rewrite_url(&raw, &scope), Err(RewriteError::InvalidScope));
    }

    #[test]
    fn validates_scope_before_destination_and_does_not_echo_inputs() {
        let keys = TokenKeys::from_derived(&[7; 32], &[], 1);
        let absent = TokenKeys::default();
        for scope in [
            delivery(&absent),
            Delivery {
                mailbox: 0,
                ..delivery(&keys)
            },
            Delivery {
                now: -1,
                ..delivery(&keys)
            },
            Delivery {
                now: i64::MAX,
                ..delivery(&keys)
            },
            Delivery {
                message_id: "a\r\nb",
                ..delivery(&keys)
            },
            Delivery {
                message_id: "a\u{2066}b",
                ..delivery(&keys)
            },
        ] {
            assert_eq!(
                rewrite_url("javascript:private", &scope),
                Err(RewriteError::InvalidScope)
            );
        }
        let error = rewrite_url(
            "https://private.example@other.example/?secret",
            &delivery(&keys),
        )
        .unwrap_err();
        assert_eq!(format!("{error} {error:?}"), "UserInfo UserInfo");
    }
}
