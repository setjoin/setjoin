//! Prepare HSTS once per authorized HTTPS origin, then append it at the
//! final response boundary. Never emit legacy HTTP public key pins.
//! The caller owns tenant resolution, TLS verification and authorization
//! for the requested directives (including control of all subdomains).
#![forbid(unsafe_code)]

use std::fmt::{self, Write};

pub const MAX_AGE_SECS: u64 = 63_072_000;
pub const PRELOAD_MIN_SECS: u64 = 31_536_000;
pub const HEADER_NAME: &str = "Strict-Transport-Security";
const MAX_HEADERS: usize = 128;
const MAX_NAME_BYTES: usize = 256;
const MAX_VALUE_BYTES: usize = 8192;

/// A bare DNS host and the effective HTTPS port (443 if implicit).
#[derive(Clone, Copy)]
pub struct Origin<'a> {
    pub tenant_id: i64,
    pub host: &'a str,
    pub port: u16,
}

/// When used as a tenant floor, each enabled flag is mandatory.
#[derive(Clone, Copy)]
pub struct Directives {
    pub max_age_secs: u64,
    pub include_subdomains: bool,
    pub preload: bool,
}

impl Directives {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_AGE_SECS).contains(&self.max_age_secs) {
            return Err(Denial::InvalidMaxAge);
        }
        if self.preload && (!self.include_subdomains || self.max_age_secs < PRELOAD_MIN_SECS) {
            return Err(Denial::InvalidPreload);
        }
        Ok(())
    }
}

/// Fixed diagnostics contain no tenant, host, parser error or header data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidOrigin,
    HttpsRequired,
    OriginMismatch,
    InvalidMaxAge,
    InvalidPreload,
    Downgrade,
    ConflictingHeader,
    InvalidHeader,
    Limit,
}

fn valid_dns_syntax(host: &str) -> bool {
    if host.len() > 253
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return false;
    }
    let Some((_, last)) = host.rsplit_once('.') else {
        return false;
    };
    // Reject WHATWG numeric endings, including short, octal and hex IPv4.
    !last.bytes().all(|b| b.is_ascii_digit())
        && !last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_transport_header(name: &str) -> bool {
    name.eq_ignore_ascii_case(HEADER_NAME)
        || name.eq_ignore_ascii_case("Public-Key-Pins")
        || name.eq_ignore_ascii_case("Public-Key-Pins-Report-Only")
}

fn check_headers(headers: &[(&str, &str)]) -> Result<(), Denial> {
    if headers.len() >= MAX_HEADERS {
        return Err(Denial::Limit);
    }
    for &(name, value) in headers {
        if name.len() > MAX_NAME_BYTES || value.len() > MAX_VALUE_BYTES {
            return Err(Denial::Limit);
        }
        // HTTP token names and single-line printable ASCII values only.
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || !value.bytes().all(|b| (b' '..=b'~').contains(&b))
        {
            return Err(Denial::InvalidHeader);
        }
        // A Connection option could strip HSTS at a proxy. A declared
        // trailer could introduce another transport policy after the body.
        let names_fields =
            name.eq_ignore_ascii_case("Connection") || name.eq_ignore_ascii_case("Trailer");
        if is_transport_header(name)
            || (names_fields && value.split(',').any(|s| is_transport_header(s.trim())))
        {
            return Err(Denial::ConflictingHeader);
        }
    }
    Ok(())
}

pub struct Guard<'a> {
    origin: Origin<'a>,
    value: String,
}

impl fmt::Debug for Guard<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Guard([redacted])")
    }
}

impl<'a> Guard<'a> {
    /// Supply the URL parser from the HTTP layer (this crate has no URL
    /// dependency). Use the following adapter for IDNA validation.
    ///
    /// ```text
    /// |host| match url::Host::parse(host).ok()? {
    ///     url::Host::Domain(domain) => Some(domain),
    ///     _ => None,
    /// }
    /// ```
    pub fn new(
        origin: Origin<'a>,
        floor: Directives,
        requested: Directives,
        parse_domain: impl FnOnce(&str) -> Option<String>,
    ) -> Result<Self, Denial> {
        if origin.tenant_id <= 0 || origin.port == 0 || !valid_dns_syntax(origin.host) {
            return Err(Denial::InvalidOrigin);
        }
        floor.validate()?;
        requested.validate()?;
        if requested.max_age_secs < floor.max_age_secs
            || (floor.include_subdomains && !requested.include_subdomains)
            || (floor.preload && !requested.preload)
        {
            return Err(Denial::Downgrade);
        }
        let domain = parse_domain(origin.host).ok_or(Denial::InvalidOrigin)?;
        if !domain.eq_ignore_ascii_case(origin.host) {
            return Err(Denial::InvalidOrigin);
        }

        let mut value = String::new();
        value
            .try_reserve("max-age=63072000; includeSubDomains; preload".len())
            .map_err(|_| Denial::Limit)?;
        write!(value, "max-age={}", requested.max_age_secs).map_err(|_| Denial::Limit)?;
        if requested.include_subdomains {
            value.push_str("; includeSubDomains");
        }
        if requested.preload {
            value.push_str("; preload");
        }
        Ok(Self { origin, value })
    }

    /// Pass the complete response fields and the independently verified
    /// HTTPS origin (None for plaintext or unverified transport). Accepts up
    /// to 128 fields including HSTS, with names up to 256 bytes and printable
    /// ASCII values up to 8192 bytes. On denial discard the response. The
    /// fields are unchanged on every error.
    pub fn append<'h>(
        &'h self,
        https: Option<Origin<'_>>,
        headers: &mut Vec<(&'h str, &'h str)>,
    ) -> Result<(), Denial> {
        let actual = https.ok_or(Denial::HttpsRequired)?;
        // Exact equality to the validated DNS name also bounds the input.
        // includeSubDomains never authorizes emission on a child origin.
        if actual.tenant_id != self.origin.tenant_id
            || actual.port != self.origin.port
            || !actual.host.eq_ignore_ascii_case(self.origin.host)
        {
            return Err(Denial::OriginMismatch);
        }
        check_headers(headers)?;
        headers.try_reserve(1).map_err(|_| Denial::Limit)?;
        headers.push((HEADER_NAME, &self.value));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: Origin<'static> = Origin {
        tenant_id: 7,
        host: "Mail.Example.test",
        port: 443,
    };
    const FLOOR: Directives = Directives {
        max_age_secs: 86_400,
        include_subdomains: false,
        preload: false,
    };
    const PRELOAD: Directives = Directives {
        max_age_secs: PRELOAD_MIN_SECS,
        include_subdomains: true,
        preload: true,
    };

    fn guard(floor: Directives, requested: Directives) -> Result<Guard<'static>, Denial> {
        Guard::new(ORIGIN, floor, requested, |host| {
            assert_eq!(host, ORIGIN.host);
            Some("mail.example.test".into())
        })
    }

    #[test]
    fn emits_one_canonical_field_at_each_boundary() {
        let subdomains = Directives {
            include_subdomains: true,
            ..FLOOR
        };
        let ceiling = Directives {
            max_age_secs: MAX_AGE_SECS,
            ..PRELOAD
        };
        for (requested, expected) in [
            (FLOOR, "max-age=86400"),
            (subdomains, "max-age=86400; includeSubDomains"),
            (PRELOAD, "max-age=31536000; includeSubDomains; preload"),
            (ceiling, "max-age=63072000; includeSubDomains; preload"),
        ] {
            let guard = guard(FLOOR, requested).unwrap();
            let actual = Some(Origin {
                host: "mail.example.test",
                ..ORIGIN
            });
            let mut fields = vec![("X-Test", "one")];
            guard.append(actual, &mut fields).unwrap();
            assert_eq!(
                guard.append(actual, &mut fields),
                Err(Denial::ConflictingHeader)
            );
            assert_eq!(fields, [("X-Test", "one"), (HEADER_NAME, expected)]);
        }
    }

    #[test]
    fn rejects_invalid_floors_and_requests_without_clamping() {
        for max_age_secs in [0, MAX_AGE_SECS + 1, u64::MAX] {
            let bad = Directives {
                max_age_secs,
                ..FLOOR
            };
            assert_eq!(guard(bad, FLOOR).unwrap_err(), Denial::InvalidMaxAge);
            assert_eq!(guard(FLOOR, bad).unwrap_err(), Denial::InvalidMaxAge);
        }
        for bad in [
            Directives {
                max_age_secs: PRELOAD_MIN_SECS - 1,
                ..PRELOAD
            },
            Directives {
                include_subdomains: false,
                ..PRELOAD
            },
        ] {
            assert_eq!(guard(bad, PRELOAD).unwrap_err(), Denial::InvalidPreload);
            assert_eq!(guard(FLOOR, bad).unwrap_err(), Denial::InvalidPreload);
        }
    }

    #[test]
    fn rejects_downgrades_of_duration_or_required_flags() {
        let shorter = Directives {
            max_age_secs: FLOOR.max_age_secs - 1,
            ..FLOOR
        };
        let longer = Directives {
            max_age_secs: MAX_AGE_SECS,
            ..FLOOR
        };
        let subdomains = Directives {
            include_subdomains: true,
            ..longer
        };
        assert_eq!(guard(FLOOR, shorter).unwrap_err(), Denial::Downgrade);
        assert_eq!(guard(subdomains, longer).unwrap_err(), Denial::Downgrade);
        assert_eq!(guard(PRELOAD, subdomains).unwrap_err(), Denial::Downgrade);
    }

    #[test]
    fn requires_verified_exact_tenant_host_and_port() {
        let guard = guard(PRELOAD, PRELOAD).unwrap();
        let mut fields = Vec::new();
        assert_eq!(guard.append(None, &mut fields), Err(Denial::HttpsRequired));
        for actual in [
            Origin {
                tenant_id: 8,
                ..ORIGIN
            },
            Origin {
                port: 8443,
                ..ORIGIN
            },
            Origin {
                host: "child.mail.example.test",
                ..ORIGIN
            },
            Origin {
                host: "example.test",
                ..ORIGIN
            },
            Origin {
                host: "mail.example.test.evil",
                ..ORIGIN
            },
            Origin {
                host: "mail.example.test.",
                ..ORIGIN
            },
        ] {
            assert_eq!(
                guard.append(Some(actual), &mut fields),
                Err(Denial::OriginMismatch)
            );
        }
        assert!(fields.is_empty());
    }

    #[test]
    fn invalid_scope_and_ip_spellings_fail_before_parsing() {
        let reject = |origin| {
            assert_eq!(
                Guard::new(origin, FLOOR, FLOOR, |_| panic!("parser called")).unwrap_err(),
                Denial::InvalidOrigin
            );
        };
        reject(Origin {
            tenant_id: 0,
            ..ORIGIN
        });
        reject(Origin { port: 0, ..ORIGIN });
        let long_label = format!("{}.test", "x".repeat(64));
        let long_name = format!("{}test", "aaaa.".repeat(50));
        for host in [
            "",
            "localhost",
            ".example.test",
            "example..test",
            "example.test.",
            "a-.test",
            "-a.test",
            "*.test",
            "a_b.test",
            "user@a.test",
            "a.test:443",
            "https://a.test",
            "a%2etest",
            "a.test/path",
            "192.0.2.1",
            "127.1",
            "2130706433",
            "0177.0.0.1",
            "0x7f.0X01",
            "a.0x",
            "a.9999999999999999",
            "[::1]",
            "::1",
            &long_label,
            &long_name,
        ] {
            reject(Origin { host, ..ORIGIN });
        }
    }

    #[test]
    fn parser_rejection_or_rewriting_fails_closed() {
        for result in [None, Some("other.example.test".to_owned())] {
            assert_eq!(
                Guard::new(ORIGIN, FLOOR, FLOOR, |_| result).unwrap_err(),
                Denial::InvalidOrigin
            );
        }
    }

    #[test]
    fn existing_hsts_or_hpkp_blocks_the_entire_append() {
        let guard = guard(FLOOR, FLOOR).unwrap();
        for (name, value) in [
            ("strict-transport-SECURITY", "max-age=86400"),
            (HEADER_NAME, "max-age=0"),
            ("PUBLIC-Key-Pins", ""),
            ("public-key-pins-report-only", "max-age=1"),
            ("Connection", "keep-alive, strict-transport-security"),
            ("trailer", "Public-Key-Pins, Digest"),
        ] {
            let original = [("X-Test", "ok"), (name, value)];
            let mut fields = original.to_vec();
            assert_eq!(
                guard.append(Some(ORIGIN), &mut fields),
                Err(Denial::ConflictingHeader)
            );
            assert_eq!(fields, original);
        }
    }

    #[test]
    fn rejects_controls_and_invisibles_in_every_text_input() {
        let guard = guard(FLOOR, FLOOR).unwrap();
        for ch in ('\0'..='\x1f').chain('\x7f'..='\u{9f}').chain([
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0100}',
            '\u{e0fff}',
        ]) {
            let injected = format!("a{ch}b.test");
            let bad = Origin {
                host: &injected,
                ..ORIGIN
            };
            assert!(Guard::new(bad, FLOOR, FLOOR, |_| panic!("parser called")).is_err());
            assert_eq!(
                guard.append(Some(bad), &mut Vec::new()),
                Err(Denial::OriginMismatch)
            );
            for field in [("X-Test", injected.as_str()), (injected.as_str(), "ok")] {
                let mut fields = vec![field];
                assert_eq!(
                    guard.append(Some(ORIGIN), &mut fields),
                    Err(Denial::InvalidHeader)
                );
                assert_eq!(fields, [field]);
            }
        }
    }

    #[test]
    fn bounded_fields_and_fixed_diagnostics() {
        let guard = guard(FLOOR, FLOOR).unwrap();
        assert_eq!(format!("{guard:?}"), "Guard([redacted])");
        let mut fields = vec![("X-Test", "ok"); MAX_HEADERS - 1];
        guard.append(Some(ORIGIN), &mut fields).unwrap();
        assert_eq!(guard.append(Some(ORIGIN), &mut fields), Err(Denial::Limit));
        let name = "X".repeat(MAX_NAME_BYTES + 1);
        let value = "x".repeat(MAX_VALUE_BYTES + 1);
        for field in [(name.as_str(), "ok"), ("X-Test", value.as_str())] {
            assert_eq!(
                guard.append(Some(ORIGIN), &mut vec![field]),
                Err(Denial::Limit)
            );
        }
        for name in ["", "X:Test", "Strict-Transport-Security "] {
            let mut fields = vec![(name, "private")];
            let err = guard.append(Some(ORIGIN), &mut fields).unwrap_err();
            assert_eq!(format!("{err:?}"), "InvalidHeader");
        }
    }
}
