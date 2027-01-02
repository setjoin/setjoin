//! Pure, bounded, pre-auth MAPI/HTTP cookie capture, canonical lowercase path
//! classification, and sensitive RFC 6265 `Set-Cookie` builders (P06).
//!
//! Zero I/O, zero logging, zero session lookup, zero extension insertion, and
//! zero heap allocation during parsing.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hyper::{
    header::{self, HeaderValue},
    HeaderMap,
};
use setjoin_http_adapters::exchange_protocol_router::{Endpoint, ExchangeProtocolRouter};
use std::fmt;

pub(crate) const MAX_COOKIE_HEADER_BYTES: usize = 4096;
pub(crate) const MAX_COOKIE_PAIRS: usize = 16;
pub(crate) const MAX_COOKIE_FIELD_BYTES: usize = 256;
pub(crate) const CONTEXT_TOKEN_RAW_BYTES: usize = 32;
pub(crate) const CONTEXT_TOKEN_LEN: usize = 43;

pub(crate) const EMSMDB_CTX_COOKIE: &str = "sj_emsmdb_ctx";
pub(crate) const EMSMDB_SEQ_COOKIE: &str = "sj_emsmdb_seq";
pub(crate) const NSPI_CTX_COOKIE: &str = "sj_nspi_ctx";
pub(crate) const NSPI_SEQ_COOKIE: &str = "sj_nspi_seq";

const RESERVED_NAMES: [&str; 4] = [
    EMSMDB_CTX_COOKIE,
    EMSMDB_SEQ_COOKIE,
    NSPI_CTX_COOKIE,
    NSPI_SEQ_COOKIE,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapiCookieEndpoint {
    Emsmdb,
    Nspi,
}

impl MapiCookieEndpoint {
    pub(crate) const fn ctx_name(self) -> &'static str {
        match self {
            Self::Emsmdb => EMSMDB_CTX_COOKIE,
            Self::Nspi => NSPI_CTX_COOKIE,
        }
    }

    pub(crate) const fn seq_name(self) -> &'static str {
        match self {
            Self::Emsmdb => EMSMDB_SEQ_COOKIE,
            Self::Nspi => NSPI_SEQ_COOKIE,
        }
    }

    /// RFC 6265 `Path` matching covers the slashless path, trailing-slash path,
    /// and descendants at the jar layer. Server-side `classify_trial_mapi_path`
    /// strictly rejects descendant paths.
    pub(crate) const fn cookie_path(self) -> &'static str {
        match self {
            Self::Emsmdb => "/mapi/emsmdb",
            Self::Nspi => "/mapi/nspi",
        }
    }
}

/// Exact canonical lowercase classifier. Rejects uppercase variants, descendant
/// paths, percent-encoding, backslashes, dot segments, and double slashes.
pub fn classify_trial_mapi_path(path: &str) -> Option<MapiCookieEndpoint> {
    if !matches!(
        ExchangeProtocolRouter::recognize(path),
        Some(Endpoint::Mapi)
    ) {
        return None;
    }
    match path {
        "/mapi/emsmdb" | "/mapi/emsmdb/" => Some(MapiCookieEndpoint::Emsmdb),
        "/mapi/nspi" | "/mapi/nspi/" => Some(MapiCookieEndpoint::Nspi),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ContextCookie {
    Absent,
    Malformed,
    Token([u8; CONTEXT_TOKEN_LEN]),
}

impl fmt::Debug for ContextCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("Absent"),
            Self::Malformed => f.write_str("Malformed"),
            Self::Token(_) => f.write_str("Token([REDACTED])"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeqCookie {
    Absent,
    Malformed,
    Value(u64),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PrivateMapiCookies {
    InvalidHeader,
    Parsed {
        context: ContextCookie,
        seq: SeqCookie,
    },
}

impl fmt::Debug for PrivateMapiCookies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeader => f.write_str("InvalidHeader"),
            Self::Parsed { context, seq } => f
                .debug_struct("Parsed")
                .field("context", context)
                .field("seq", seq)
                .finish(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CookieFormatError {
    InvalidToken,
}

impl fmt::Display for CookieFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidToken => f.write_str("invalid context cookie token"),
        }
    }
}

fn is_rfc6265_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e)
}

fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn trim_ows(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && is_ows(bytes[start]) {
        start += 1;
    }
    while end > start && is_ows(bytes[end - 1]) {
        end -= 1;
    }
    &s[start..end]
}

fn valid_cookie_value_syntax(value: &str) -> bool {
    let bytes = value.as_bytes();
    let inner = if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
        &bytes[1..bytes.len() - 1]
    } else {
        bytes
    };
    inner.iter().all(|&b| is_cookie_octet(b))
}

fn validate_canonical_token(raw: &[u8]) -> Option<[u8; CONTEXT_TOKEN_LEN]> {
    if raw.len() != CONTEXT_TOKEN_LEN || raw.len() > MAX_COOKIE_FIELD_BYTES {
        return None;
    }
    if !raw
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return None;
    }
    let mut decoded = [0u8; CONTEXT_TOKEN_RAW_BYTES];
    let n = URL_SAFE_NO_PAD.decode_slice(raw, &mut decoded).ok()?;
    if n != CONTEXT_TOKEN_RAW_BYTES {
        return None;
    }
    let mut reencoded = [0u8; CONTEXT_TOKEN_LEN];
    let m = URL_SAFE_NO_PAD.encode_slice(decoded, &mut reencoded).ok()?;
    if m != CONTEXT_TOKEN_LEN || reencoded != raw {
        return None;
    }
    Some(reencoded)
}

pub(crate) fn encode_context_token(
    entropy: &[u8; CONTEXT_TOKEN_RAW_BYTES],
) -> [u8; CONTEXT_TOKEN_LEN] {
    let mut out = [0u8; CONTEXT_TOKEN_LEN];
    let _ = URL_SAFE_NO_PAD.encode_slice(entropy, &mut out);
    out
}

fn parse_context_value(value: &str) -> ContextCookie {
    if value.is_empty() || value.len() > MAX_COOKIE_FIELD_BYTES {
        return ContextCookie::Malformed;
    }
    if value.starts_with('"') {
        return ContextCookie::Malformed;
    }
    match validate_canonical_token(value.as_bytes()) {
        Some(tok) => ContextCookie::Token(tok),
        None => ContextCookie::Malformed,
    }
}

fn parse_seq_value(value: &str) -> SeqCookie {
    if value.is_empty() || value.len() > MAX_COOKIE_FIELD_BYTES {
        return SeqCookie::Malformed;
    }
    if value == "0" {
        return SeqCookie::Value(0);
    }
    let bytes = value.as_bytes();
    if bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return SeqCookie::Malformed;
    }
    match value.parse::<u64>() {
        Ok(v) => SeqCookie::Value(v),
        Err(_) => SeqCookie::Malformed,
    }
}

/// Pure, bounded, two-phase cookie capture for the Mailbox trial branch.
/// Phase 1 validates raw byte bounds, UTF-8, CTLs, RFC 6265 pair syntax,
/// canonical reserved-name casing, and global ASCII case-insensitive duplicate
/// rejection across all header lines before inspecting selected values.
pub fn capture_pre_auth(headers: &HeaderMap, endpoint: MapiCookieEndpoint) -> PrivateMapiCookies {
    let mut total_bytes: usize = 0;
    let mut pair_count: usize = 0;
    let mut seen_names: [&str; MAX_COOKIE_PAIRS] = [""; MAX_COOKIE_PAIRS];
    let mut raw_ctx: Option<&str> = None;
    let mut raw_seq: Option<&str> = None;

    for (header_idx, val) in headers.get_all(header::COOKIE).iter().enumerate() {
        let raw = val.as_bytes();
        // Step 0: check raw byte limit before UTF-8, trimming, splitting, or scanning.
        let sep = if header_idx > 0 { 2usize } else { 0usize };
        let Some(next_total) = total_bytes
            .checked_add(sep)
            .and_then(|n| n.checked_add(raw.len()))
        else {
            return PrivateMapiCookies::InvalidHeader;
        };
        if next_total > MAX_COOKIE_HEADER_BYTES {
            return PrivateMapiCookies::InvalidHeader;
        }
        total_bytes = next_total;

        // Present empty header is structurally invalid.
        if raw.is_empty() {
            return PrivateMapiCookies::InvalidHeader;
        }
        // Reject CTLs other than HTAB (which is further restricted to OWS below) and DEL.
        if raw.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return PrivateMapiCookies::InvalidHeader;
        }
        let Ok(text) = std::str::from_utf8(raw) else {
            return PrivateMapiCookies::InvalidHeader;
        };
        if trim_ows(text).is_empty() {
            return PrivateMapiCookies::InvalidHeader;
        }

        for segment in text.split(';') {
            let Some(next_pairs) = pair_count.checked_add(1) else {
                return PrivateMapiCookies::InvalidHeader;
            };
            if next_pairs > MAX_COOKIE_PAIRS {
                return PrivateMapiCookies::InvalidHeader;
            }
            let pair = trim_ows(segment);
            if pair.is_empty() {
                return PrivateMapiCookies::InvalidHeader;
            }
            let Some((name, value)) = pair.split_once('=') else {
                return PrivateMapiCookies::InvalidHeader;
            };
            if name.is_empty()
                || name.len() > MAX_COOKIE_FIELD_BYTES
                || !name.bytes().all(is_rfc6265_token_byte)
            {
                return PrivateMapiCookies::InvalidHeader;
            }
            // Reject duplicates across ALL names and ALL lines (ASCII case-insensitive).
            if seen_names[..pair_count]
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(name))
            {
                return PrivateMapiCookies::InvalidHeader;
            }
            // Reserved names must use exact canonical lowercase spelling.
            for reserved in RESERVED_NAMES {
                if name.eq_ignore_ascii_case(reserved) && name != reserved {
                    return PrivateMapiCookies::InvalidHeader;
                }
            }
            if !valid_cookie_value_syntax(value) {
                return PrivateMapiCookies::InvalidHeader;
            }
            if (name == endpoint.ctx_name() || name == endpoint.seq_name())
                && value.len() > MAX_COOKIE_FIELD_BYTES
            {
                return PrivateMapiCookies::InvalidHeader;
            }
            seen_names[pair_count] = name;
            pair_count = next_pairs;

            if name == endpoint.ctx_name() {
                raw_ctx = Some(value);
            } else if name == endpoint.seq_name() {
                raw_seq = Some(value);
            }
        }
    }

    // Phase 2: decode selected fields only after all lines and pairs passed Phase 1.
    let context = match raw_ctx {
        None => ContextCookie::Absent,
        Some(v) => parse_context_value(v),
    };
    let seq = match raw_seq {
        None => SeqCookie::Absent,
        Some(v) => parse_seq_value(v),
    };
    PrivateMapiCookies::Parsed { context, seq }
}

fn sensitive_header(raw: &str) -> Result<HeaderValue, CookieFormatError> {
    let mut hv = HeaderValue::from_str(raw).map_err(|_| CookieFormatError::InvalidToken)?;
    hv.set_sensitive(true);
    Ok(hv)
}

pub fn format_set_cookie_headers(
    endpoint: MapiCookieEndpoint,
    token: &[u8; CONTEXT_TOKEN_LEN],
    seq: u64,
) -> Result<[HeaderValue; 2], CookieFormatError> {
    let canonical = validate_canonical_token(token).ok_or(CookieFormatError::InvalidToken)?;
    let tok_str = std::str::from_utf8(&canonical).map_err(|_| CookieFormatError::InvalidToken)?;
    let ctx_raw = format!(
        "{}={}; Path={}; HttpOnly; Secure; SameSite=Strict",
        endpoint.ctx_name(),
        tok_str,
        endpoint.cookie_path(),
    );
    let seq_raw = format!(
        "{}={}; Path={}; HttpOnly; Secure; SameSite=Strict",
        endpoint.seq_name(),
        seq,
        endpoint.cookie_path(),
    );
    Ok([sensitive_header(&ctx_raw)?, sensitive_header(&seq_raw)?])
}

pub fn format_clear_cookie_headers(endpoint: MapiCookieEndpoint) -> [HeaderValue; 2] {
    let ctx_raw = format!(
        "{}=; Path={}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=Strict",
        endpoint.ctx_name(),
        endpoint.cookie_path(),
    );
    let seq_raw = format!(
        "{}=; Path={}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=Strict",
        endpoint.seq_name(),
        endpoint.cookie_path(),
    );
    let build = |s: &str| {
        let mut hv = HeaderValue::from_str(s).unwrap_or_else(|_| HeaderValue::from_static(""));
        hv.set_sensitive(true);
        hv
    };
    [build(&ctx_raw), build(&seq_raw)]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_token(byte: u8) -> [u8; CONTEXT_TOKEN_LEN] {
        encode_context_token(&[byte; CONTEXT_TOKEN_RAW_BYTES])
    }

    fn tok_str(t: &[u8; CONTEXT_TOKEN_LEN]) -> &str {
        std::str::from_utf8(t).unwrap()
    }

    fn headers_with(lines: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for l in lines {
            h.append(header::COOKIE, HeaderValue::from_str(l).unwrap());
        }
        h
    }

    #[test]
    fn classify_canonical_lowercase_paths_and_reject_others() {
        assert_eq!(
            classify_trial_mapi_path("/mapi/emsmdb"),
            Some(MapiCookieEndpoint::Emsmdb)
        );
        assert_eq!(
            classify_trial_mapi_path("/mapi/emsmdb/"),
            Some(MapiCookieEndpoint::Emsmdb)
        );
        assert_eq!(
            classify_trial_mapi_path("/mapi/nspi"),
            Some(MapiCookieEndpoint::Nspi)
        );
        assert_eq!(
            classify_trial_mapi_path("/mapi/nspi/"),
            Some(MapiCookieEndpoint::Nspi)
        );
        for rejected in [
            "/MAPI/EMSMDB/",
            "/MAPI/emsmdb",
            "/mapi/NSPI/",
            "/mapi/emsmdb/example",
            "/mapi/nspi/example",
            "/mapi/emsmdb2",
            "/mapi//emsmdb/",
            "/mapi/./emsmdb/",
            "/mapi/../mapi/emsmdb/",
            "/mapi/emsmdb%2f",
            "/mapi\\emsmdb",
            "/ews/exchange.asmx",
        ] {
            assert_eq!(classify_trial_mapi_path(rejected), None, "path={rejected}");
        }
    }

    #[test]
    fn cookie_header_total_bytes_4096_exact_and_overflow() {
        let prefix = "a=";
        let exact_val = "x".repeat(MAX_COOKIE_HEADER_BYTES - prefix.len());
        let exact = format!("{prefix}{exact_val}");
        assert_eq!(exact.len(), 4096);
        assert_eq!(
            capture_pre_auth(&headers_with(&[&exact]), MapiCookieEndpoint::Emsmdb),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Absent,
                seq: SeqCookie::Absent,
            }
        );

        let over = format!("{exact}x");
        assert_eq!(
            capture_pre_auth(&headers_with(&[&over]), MapiCookieEndpoint::Emsmdb),
            PrivateMapiCookies::InvalidHeader
        );

        // Multi-line virtual "; " (2 bytes) counts toward 4096.
        let l1 = format!("a={}", "x".repeat(2000));
        let l2 = format!("b={}", "y".repeat(2090)); // 2002 + 2 + 2092 = 4096
        assert_eq!(
            capture_pre_auth(&headers_with(&[&l1, &l2]), MapiCookieEndpoint::Emsmdb),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Absent,
                seq: SeqCookie::Absent,
            }
        );
        let l2_over = format!("{l2}z"); // 4097
        assert_eq!(
            capture_pre_auth(&headers_with(&[&l1, &l2_over]), MapiCookieEndpoint::Emsmdb),
            PrivateMapiCookies::InvalidHeader
        );
    }

    #[test]
    fn cookie_header_pairs_16_exact_and_overflow() {
        let pairs_16: Vec<String> = (0..16).map(|i| format!("k{i}=v{i}")).collect();
        let line16 = pairs_16.join("; ");
        assert_eq!(
            capture_pre_auth(&headers_with(&[&line16]), MapiCookieEndpoint::Emsmdb),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Absent,
                seq: SeqCookie::Absent,
            }
        );
        let line17 = format!("{line16}; k16=v16");
        assert_eq!(
            capture_pre_auth(&headers_with(&[&line17]), MapiCookieEndpoint::Emsmdb),
            PrivateMapiCookies::InvalidHeader
        );
        // Split across multiple header lines.
        let lines: Vec<String> = (0..16).map(|i| format!("p{i}=1")).collect();
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        assert_eq!(
            capture_pre_auth(&headers_with(&refs), MapiCookieEndpoint::Nspi),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Absent,
                seq: SeqCookie::Absent,
            }
        );
        let mut refs17 = refs;
        refs17.push("p16=1");
        assert_eq!(
            capture_pre_auth(&headers_with(&refs17), MapiCookieEndpoint::Nspi),
            PrivateMapiCookies::InvalidHeader
        );
    }

    #[test]
    fn phase1_precedence_duplicates_and_reserved_casing() {
        // Mixed failure in both orders -> InvalidHeader always wins over Malformed.
        assert_eq!(
            capture_pre_auth(
                &headers_with(&["sj_emsmdb_seq=01; bad=\"unterminated"]),
                MapiCookieEndpoint::Emsmdb
            ),
            PrivateMapiCookies::InvalidHeader
        );
        assert_eq!(
            capture_pre_auth(
                &headers_with(&["bad=\"unterminated; sj_emsmdb_seq=01"]),
                MapiCookieEndpoint::Emsmdb
            ),
            PrivateMapiCookies::InvalidHeader
        );

        // Quoted selected field passes Phase 1 but fails Phase 2 as Malformed.
        assert_eq!(
            capture_pre_auth(
                &headers_with(&["sj_emsmdb_seq=\"12\""]),
                MapiCookieEndpoint::Emsmdb
            ),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Absent,
                seq: SeqCookie::Malformed,
            }
        );

        // Invalid names, missing '=', empty name.
        for bad in [
            "=value",
            "bad,name=x",
            "no_equals",
            "sj_emsmdb_seq=\"unterminated",
            "bad=a b",
            "bad=\"a\\\"b\"",
            "",
            "   ",
            "\t",
            "; a=1",
            "a=1;",
            "a=1;;b=2",
            "a=1;   ;b=2",
            "a =1",
            "a= 1",
        ] {
            assert_eq!(
                capture_pre_auth(&headers_with(&[bad]), MapiCookieEndpoint::Emsmdb),
                PrivateMapiCookies::InvalidHeader,
                "bad={bad:?}"
            );
        }

        // Cross-line duplicates (selected and unrelated, ASCII case-insensitive).
        assert_eq!(
            capture_pre_auth(
                &headers_with(&["foo=1", "FOO=2"]),
                MapiCookieEndpoint::Emsmdb
            ),
            PrivateMapiCookies::InvalidHeader
        );
        assert_eq!(
            capture_pre_auth(
                &headers_with(&["sj_emsmdb_ctx=a", "sj_emsmdb_ctx=b"]),
                MapiCookieEndpoint::Emsmdb
            ),
            PrivateMapiCookies::InvalidHeader
        );

        // Case-only variants of reserved names on both endpoints -> InvalidHeader.
        for variant in [
            "SJ_EMSMDB_CTX=abc",
            "Sj_Emsmdb_Seq=0",
            "SJ_NSPI_CTX=abc",
            "Sj_Nspi_Seq=0",
        ] {
            assert_eq!(
                capture_pre_auth(&headers_with(&[variant]), MapiCookieEndpoint::Emsmdb),
                PrivateMapiCookies::InvalidHeader,
                "variant={variant}"
            );
            assert_eq!(
                capture_pre_auth(&headers_with(&[variant]), MapiCookieEndpoint::Nspi),
                PrivateMapiCookies::InvalidHeader,
                "variant={variant}"
            );
        }

        // Non-UTF-8 and CTL rejection.
        let mut bad_bytes = HeaderMap::new();
        bad_bytes.insert(header::COOKIE, HeaderValue::from_bytes(b"a=\xff").unwrap());
        assert_eq!(
            capture_pre_auth(&bad_bytes, MapiCookieEndpoint::Emsmdb),
            PrivateMapiCookies::InvalidHeader
        );
    }

    #[test]
    fn canonical_tokens_whitespace_unrelated_and_sequence_boundaries() {
        let tok = sample_token(0xab);
        let line = format!(
            " \tother=\"quoted_ok\"; sj_emsmdb_ctx={};\tsj_emsmdb_seq=18446744073709551615 \t",
            tok_str(&tok)
        );
        assert_eq!(
            capture_pre_auth(&headers_with(&[&line]), MapiCookieEndpoint::Emsmdb),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Token(tok),
                seq: SeqCookie::Value(u64::MAX),
            }
        );

        // Sibling endpoint cookie ignored as unrelated.
        let sibling = format!("sj_emsmdb_ctx={}", tok_str(&tok));
        assert_eq!(
            capture_pre_auth(&headers_with(&[&sibling]), MapiCookieEndpoint::Nspi),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Absent,
                seq: SeqCookie::Absent,
            }
        );

        // Non-zero trailing unused bits in char 43 rejected.
        // 32 bytes -> 256 bits; 43 base64url chars -> 258 bits; char 43 must have low 2 bits == 0.
        let mut bad_bits = tok;
        bad_bits[42] = b'B'; // index 1 (0b000001) -> unused low bit set!
        let bad_line = format!("sj_emsmdb_ctx={}", tok_str(&bad_bits));
        assert_eq!(
            capture_pre_auth(&headers_with(&[&bad_line]), MapiCookieEndpoint::Emsmdb),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Malformed,
                seq: SeqCookie::Absent,
            }
        );
        assert_eq!(
            format_set_cookie_headers(MapiCookieEndpoint::Emsmdb, &bad_bits, 0),
            Err(CookieFormatError::InvalidToken)
        );

        // Length 0, 42, 44, 256 -> Malformed; 257 -> InvalidHeader (Phase 1 limit).
        for n in [0usize, 42, 44, 256] {
            let l = format!("sj_emsmdb_ctx={}", "A".repeat(n));
            assert_eq!(
                capture_pre_auth(&headers_with(&[&l]), MapiCookieEndpoint::Emsmdb),
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Malformed,
                    seq: SeqCookie::Absent,
                },
                "len={n}"
            );
        }
        let ctx_257 = format!("sj_emsmdb_ctx={}", "A".repeat(257));
        assert_eq!(
            capture_pre_auth(&headers_with(&[&ctx_257]), MapiCookieEndpoint::Emsmdb),
            PrivateMapiCookies::InvalidHeader
        );
        let seq_256 = format!("sj_nspi_seq={}", "9".repeat(256));
        assert_eq!(
            capture_pre_auth(&headers_with(&[&seq_256]), MapiCookieEndpoint::Nspi),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Absent,
                seq: SeqCookie::Malformed,
            }
        );
        let seq_257 = format!("sj_nspi_seq={}", "9".repeat(257));
        assert_eq!(
            capture_pre_auth(&headers_with(&[&seq_257]), MapiCookieEndpoint::Nspi),
            PrivateMapiCookies::InvalidHeader
        );

        // Sequence cases.
        for bad_seq in ["", "01", "+1", "-1", "abc", "18446744073709551616"] {
            let l = format!("sj_emsmdb_seq={bad_seq}");
            assert_eq!(
                capture_pre_auth(&headers_with(&[&l]), MapiCookieEndpoint::Emsmdb),
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Malformed,
                },
                "bad_seq={bad_seq}"
            );
        }
        assert_eq!(
            capture_pre_auth(
                &headers_with(&["sj_emsmdb_seq=0"]),
                MapiCookieEndpoint::Emsmdb
            ),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Absent,
                seq: SeqCookie::Value(0),
            }
        );
    }

    #[test]
    fn outbound_set_and_clear_headers_and_complete_redaction() {
        let tok = sample_token(0x55);
        let raw_tok = tok_str(&tok);

        // Capture Debug redaction (no raw string, no decimal byte array).
        let ctx_dbg = format!("{:?}", ContextCookie::Token(tok));
        assert_eq!(ctx_dbg, "Token([REDACTED])");
        let parsed = PrivateMapiCookies::Parsed {
            context: ContextCookie::Token(tok),
            seq: SeqCookie::Value(7),
        };
        let p_dbg = format!("{parsed:?}");
        assert!(!p_dbg.contains(raw_tok));
        assert!(!p_dbg.contains(&format!("{}", tok[0])));

        for ep in [MapiCookieEndpoint::Emsmdb, MapiCookieEndpoint::Nspi] {
            let [ctx_hv, seq_hv] = format_set_cookie_headers(ep, &tok, 7).unwrap();
            assert!(ctx_hv.is_sensitive());
            assert!(seq_hv.is_sensitive());
            assert_eq!(
                ctx_hv.to_str().unwrap(),
                format!(
                    "{}={raw_tok}; Path={}; HttpOnly; Secure; SameSite=Strict",
                    ep.ctx_name(),
                    ep.cookie_path()
                )
            );
            assert_eq!(
                seq_hv.to_str().unwrap(),
                format!(
                    "{}=7; Path={}; HttpOnly; Secure; SameSite=Strict",
                    ep.seq_name(),
                    ep.cookie_path()
                )
            );
            let mut map = HeaderMap::new();
            map.append(header::SET_COOKIE, ctx_hv.clone());
            map.append(header::SET_COOKIE, seq_hv.clone());
            assert!(!format!("{ctx_hv:?}").contains(raw_tok));
            assert!(!format!("{:?}", [&ctx_hv, &seq_hv]).contains(raw_tok));
            assert!(!format!("{map:?}").contains(raw_tok));

            let [clr_ctx, clr_seq] = format_clear_cookie_headers(ep);
            assert!(clr_ctx.is_sensitive());
            assert!(clr_seq.is_sensitive());
            assert_eq!(
                clr_ctx.to_str().unwrap(),
                format!(
                    "{}=; Path={}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=Strict",
                    ep.ctx_name(),
                    ep.cookie_path()
                )
            );
            assert_eq!(
                clr_seq.to_str().unwrap(),
                format!(
                    "{}=; Path={}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=Strict",
                    ep.seq_name(),
                    ep.cookie_path()
                )
            );
        }
        assert_eq!(
            format!("{}", CookieFormatError::InvalidToken),
            "invalid context cookie token"
        );
        assert_eq!(format!("{:?}", ContextCookie::Absent), "Absent");
        assert_eq!(format!("{:?}", ContextCookie::Malformed), "Malformed");
        assert_eq!(
            format!("{:?}", PrivateMapiCookies::InvalidHeader),
            "InvalidHeader"
        );
        assert_eq!(validate_canonical_token(b"short"), None);
        assert_eq!(validate_canonical_token(&[b'!'; CONTEXT_TOKEN_LEN]), None);
        assert_eq!(
            parse_context_value(&"a".repeat(MAX_COOKIE_FIELD_BYTES + 1)),
            ContextCookie::Malformed
        );
        assert_eq!(parse_context_value("\"quoted\""), ContextCookie::Malformed);
        assert_eq!(parse_seq_value(""), SeqCookie::Malformed);
        assert_eq!(
            parse_seq_value(&"1".repeat(MAX_COOKIE_FIELD_BYTES + 1)),
            SeqCookie::Malformed
        );
        assert_eq!(parse_seq_value("01"), SeqCookie::Malformed);
        assert_eq!(
            parse_seq_value("99999999999999999999999999"),
            SeqCookie::Malformed
        );
        let mut hdr = HeaderMap::new();
        hdr.insert(header::COOKIE, header::HeaderValue::from_static(""));
        assert_eq!(
            capture_pre_auth(&hdr, MapiCookieEndpoint::Emsmdb),
            PrivateMapiCookies::InvalidHeader
        );
        hdr.insert(header::COOKIE, header::HeaderValue::from_static("   \t  "));
        assert_eq!(
            capture_pre_auth(&hdr, MapiCookieEndpoint::Emsmdb),
            PrivateMapiCookies::InvalidHeader
        );
        hdr.insert(header::COOKIE, header::HeaderValue::from_static("a=b; "));
        assert_eq!(
            capture_pre_auth(&hdr, MapiCookieEndpoint::Emsmdb),
            PrivateMapiCookies::InvalidHeader
        );
    }
}
