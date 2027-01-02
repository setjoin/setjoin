//! Check every unfolded Authentication-Results field before deduplication.
//! The receiver must establish provenance independently of header text. On
//! success strip all pre-ingress fields. On error reject the whole batch,
//! never retry a prefix. Use verifier evidence for scoring even on success.
//!
//! Strict RFC 8601 profile for RFC 5322 mail: ASCII, bare host-style service
//! IDs, optional version 1, and no obsolete folding or encoded-word decoding.
#![forbid(unsafe_code)]

pub const MAX_TRUSTED_IDS: usize = 32;
pub const MAX_HEADERS: usize = 32;
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_TOTAL_BYTES: usize = 64 * 1024;
pub const MAX_METHODS: usize = 128;
pub const MAX_COMMENT_DEPTH: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_headers: usize,
    pub max_header_bytes: usize,
    /// Across both sources, including leading and trailing whitespace.
    pub max_total_bytes: usize,
    /// Across both sources, including repeated and extension methods.
    pub max_methods: usize,
    pub max_comment_depth: usize,
}

/// Complete field bodies, without field names or colons. Never infer the
/// boundary from a Received field, a claimed ID or the first matching field.
#[derive(Clone, Copy)]
pub struct Headers<'a> {
    /// Everything present on receipt, including claims of a local identity.
    pub before_ingress: &'a [&'a str],
    /// Only fields the trusted receiver generated for this message.
    pub local: &'a [&'a str],
}

#[must_use = "strip every pre-ingress field before passing the message on"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    pub strip_before_ingress: usize,
    pub keep_local: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    TooManyHeaders,
    HeaderTooLong,
    TotalBytesExceeded,
    TooManyMethods,
    CommentTooDeep,
    InvalidHeader,
    DuplicateAuthservId,
    BoundaryMismatch,
    ExternalPass,
    Capacity,
}

pub struct AuthResultsSpoofGuard<'a> {
    policy: Policy,
    trusted: &'a [&'a str],
}

impl<'a> AuthResultsSpoofGuard<'a> {
    /// Use the receiver's configured local identities for this routing context.
    pub fn new(policy: Policy, trusted: &'a [&'a str]) -> Result<Self, Denial> {
        if !(1..=MAX_HEADERS).contains(&policy.max_headers)
            || !(1..=MAX_HEADER_BYTES).contains(&policy.max_header_bytes)
            || !(1..=MAX_TOTAL_BYTES).contains(&policy.max_total_bytes)
            || !(1..=MAX_METHODS).contains(&policy.max_methods)
            || !(1..=MAX_COMMENT_DEPTH).contains(&policy.max_comment_depth)
            || !(1..=MAX_TRUSTED_IDS).contains(&trusted.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        for (index, id) in trusted.iter().enumerate() {
            if !valid_id(id)
                || trusted
                    .iter()
                    .take(index)
                    .any(|other| id.eq_ignore_ascii_case(other))
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(Self { policy, trusted })
    }

    pub fn evaluate(&self, headers: Headers<'_>) -> Result<Plan, Denial> {
        let count = headers
            .before_ingress
            .len()
            .checked_add(headers.local.len())
            .filter(|&n| n <= self.policy.max_headers)
            .ok_or(Denial::TooManyHeaders)?;
        let mut bytes_left = self.policy.max_total_bytes;
        for body in headers.before_ingress.iter().chain(headers.local) {
            if body.len() > self.policy.max_header_bytes {
                return Err(Denial::HeaderTooLong);
            }
            bytes_left = bytes_left
                .checked_sub(body.len())
                .ok_or(Denial::TotalBytesExceeded)?;
        }

        let mut seen: Vec<&str> = Vec::new();
        seen.try_reserve(count).map_err(|_| Denial::Capacity)?;
        let mut methods_left = self.policy.max_methods;
        for (local, fields) in [(true, headers.local), (false, headers.before_ingress)] {
            for &body in fields {
                let mut parser = Parser::new(body, self.policy.max_comment_depth)?;
                let id = parser.service()?;
                if seen.iter().any(|other| id.eq_ignore_ascii_case(other)) {
                    return Err(Denial::DuplicateAuthservId);
                }
                if local
                    != self
                        .trusted
                        .iter()
                        .any(|other| id.eq_ignore_ascii_case(other))
                {
                    return Err(Denial::BoundaryMismatch);
                }
                seen.push(id);
                parser.results(&mut methods_left, local)?;
            }
        }
        Ok(Plan {
            strip_before_ingress: headers.before_ingress.len(),
            keep_local: headers.local.len(),
        })
    }
}

// Match SMTP's bare authserv-id syntax, including single-label services.
// These identifiers are compared literally with ASCII case folding.
fn valid_id(id: &str) -> bool {
    (1..=253).contains(&id.len())
        && id.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && id
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// Report a top-level SPF pass in the RFC 8601 payload after the ARC
/// instance tag. Only the independent verifier can attest to alignment.
pub(super) fn validate_arc_payload(body: &str) -> Result<bool, Denial> {
    let mut parser = Parser::new(body, MAX_COMMENT_DEPTH)?;
    parser.service()?;
    let mut methods_left = MAX_METHODS;
    parser.results(&mut methods_left, true)
}

struct Parser<'a> {
    rest: &'a str,
    max_depth: usize,
}

impl<'a> Parser<'a> {
    fn new(rest: &'a str, max_depth: usize) -> Result<Self, Denial> {
        // Validate even ignored comments, quoted pairs and stripped fields.
        if !rest.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~')) {
            return Err(Denial::InvalidHeader);
        }
        Ok(Self { rest, max_depth })
    }

    fn consume(&mut self, ch: char) -> bool {
        if let Some(tail) = self.rest.strip_prefix(ch) {
            self.rest = tail;
            true
        } else {
            false
        }
    }

    fn token(&mut self, allowed: impl Fn(char) -> bool) -> Result<&'a str, Denial> {
        let end = self.rest.find(|c| !allowed(c)).unwrap_or(self.rest.len());
        let (token, tail) = self
            .rest
            .split_at_checked(end)
            .ok_or(Denial::InvalidHeader)?;
        if token.is_empty() {
            return Err(Denial::InvalidHeader);
        }
        self.rest = tail;
        Ok(token)
    }

    fn keyword(&mut self) -> Result<&'a str, Denial> {
        let word = self.token(|c| c.is_ascii_alphanumeric() || c == '-')?;
        if word.starts_with('-') || word.ends_with('-') {
            return Err(Denial::InvalidHeader);
        }
        Ok(word)
    }

    // Quoted pairs consume exactly one character. Only comments nest.
    fn delimited(&mut self, closing: char) -> Result<(), Denial> {
        let mut depth = 1usize;
        let mut chars = self.rest.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    chars.next().ok_or(Denial::InvalidHeader)?;
                }
                '(' if closing == ')' => {
                    depth = depth
                        .checked_add(1)
                        .filter(|&n| n <= self.max_depth)
                        .ok_or(Denial::CommentTooDeep)?;
                }
                c if c == closing => {
                    depth = depth.checked_sub(1).ok_or(Denial::InvalidHeader)?;
                    if depth == 0 {
                        self.rest = chars.as_str();
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
        Err(Denial::InvalidHeader)
    }

    // Keep comments as token boundaries. Removing them before parsing could
    // splice fragments of two different identifiers into one trusted name.
    fn cfws(&mut self) -> Result<bool, Denial> {
        let before = self.rest.len();
        loop {
            self.rest = self.rest.trim_start_matches([' ', '\t']);
            if !self.consume('(') {
                return Ok(before != self.rest.len());
            }
            self.delimited(')')?;
        }
    }

    fn required(&mut self, ch: char) -> Result<(), Denial> {
        if !self.consume(ch) {
            return Err(Denial::InvalidHeader);
        }
        self.cfws()?;
        Ok(())
    }

    fn service(&mut self) -> Result<&'a str, Denial> {
        self.cfws()?;
        let id = self.token(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))?;
        if !valid_id(id) {
            return Err(Denial::InvalidHeader);
        }
        if self.cfws()? && self.consume('1') {
            self.cfws()?;
        }
        self.required(';')?;
        Ok(id)
    }

    fn results(&mut self, methods_left: &mut usize, allow_pass: bool) -> Result<bool, Denial> {
        let mut first = true;
        let mut spf_pass = false;
        loop {
            let method = self.keyword()?;
            self.cfws()?;
            if method.eq_ignore_ascii_case("none") {
                return if first && self.rest.is_empty() {
                    Ok(false)
                } else {
                    Err(Denial::InvalidHeader)
                };
            }
            if method.eq_ignore_ascii_case("authserv-id") {
                return Err(Denial::DuplicateAuthservId);
            }
            *methods_left = methods_left.checked_sub(1).ok_or(Denial::TooManyMethods)?;
            first = false;
            if self.consume('/') {
                self.cfws()?;
                self.token(|c| c.is_ascii_digit())?;
                self.cfws()?;
            }
            self.required('=')?;
            let result = self.keyword()?;
            let pass = result.eq_ignore_ascii_case("pass");
            spf_pass |= pass && method.eq_ignore_ascii_case("spf");
            if !allow_pass
                && pass
                && ["dmarc", "spf", "dkim", "arc"]
                    .iter()
                    .any(|m| method.eq_ignore_ascii_case(m))
            {
                return Err(Denial::ExternalPass);
            }
            self.properties()?;
            if self.rest.is_empty() {
                return Ok(spf_pass);
            }
            self.required(';')?;
        }
    }

    // Accept a leading reason and typed properties only. An arbitrary tail
    // could otherwise hide a second method without its required semicolon.
    fn properties(&mut self) -> Result<(), Denial> {
        let mut first = true;
        loop {
            let separated = self.cfws()?;
            if self.rest.is_empty() || self.rest.starts_with(';') {
                return Ok(());
            }
            if !separated {
                return Err(Denial::InvalidHeader);
            }
            let name = self.keyword()?;
            self.cfws()?;
            let reason = first && name.eq_ignore_ascii_case("reason");
            if !reason {
                self.required('.')?;
                self.keyword()?;
                self.cfws()?;
            }
            first = false;
            self.required('=')?;
            if self.consume('"') {
                self.delimited('"')?;
            } else {
                let value = self.token(|c| c.is_ascii_graphic() && !matches!(c, '(' | ';'))?;
                if !valid_unquoted(value, reason) {
                    return Err(Denial::InvalidHeader);
                }
            }
        }
    }
}

// RFC 8601 permits an address in a typed property only. Other unquoted
// values, including reasons, must be RFC 2045 tokens.
fn valid_unquoted(value: &str, reason: bool) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return !value.chars().any(|c| "()<>@,;:\\\"/[]?=".contains(c));
    };
    !reason
        && valid_id(domain)
        && (local.is_empty()
            || local.split('.').all(|atom| {
                !atom.is_empty()
                    && atom
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/?^_`{|}~".contains(&b))
            }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        max_headers: MAX_HEADERS,
        max_header_bytes: MAX_HEADER_BYTES,
        max_total_bytes: MAX_TOTAL_BYTES,
        max_methods: MAX_METHODS,
        max_comment_depth: MAX_COMMENT_DEPTH,
    };
    const TRUSTED: &[&str] = &["mx.example.test", "Filter"];

    fn evaluate(before_ingress: &[&str], local: &[&str]) -> Result<Plan, Denial> {
        AuthResultsSpoofGuard::new(POLICY, TRUSTED)?.evaluate(Headers {
            before_ingress,
            local,
        })
    }

    #[test]
    fn provenance_and_exact_service_are_both_required() {
        assert_eq!(
            evaluate(&[], &[]),
            Ok(Plan {
                strip_before_ingress: 0,
                keep_local: 0
            })
        );
        assert_eq!(
            evaluate(
                &["remote.test; spf=fail", "other.test; none"],
                &[
                    "\tMx.Example.TEST (v)\t1 ; spf=pass; dmarc=pass",
                    "filter; ARC=pass"
                ],
            ),
            Ok(Plan {
                strip_before_ingress: 2,
                keep_local: 2
            })
        );
        for id in [
            "xmx.example.test",
            "mx.example.test.evil",
            "sub.mx.example.test",
            "mx.example",
            "mx.example.test-x",
        ] {
            let field = format!("{id}; dkim=pass");
            assert_eq!(evaluate(&[], &[&field]), Err(Denial::BoundaryMismatch));
            assert_eq!(evaluate(&[&field], &[]), Err(Denial::ExternalPass));
        }
        for body in [
            "MX.EXAMPLE.test; none",
            "(x) filter 1; spf=pass",
            "Filter; arc=fail",
        ] {
            assert_eq!(evaluate(&[body], &[]), Err(Denial::BoundaryMismatch));
        }
    }

    #[test]
    fn external_pass_is_rejected_even_after_an_innocent_method_or_field() {
        for method in ["DmArC", "sPf", "DKIM", "aRc"] {
            let body =
                format!("relay.test; dkim=fail header.s=key; {method}(x) / 1\t= (a(b)) PaSs (ok)");
            assert_eq!(
                evaluate(&["sender.test; none", &body], &["filter; dkim=pass"]),
                Err(Denial::ExternalPass)
            );
            assert!(evaluate(&[], &[&format!("filter; {method}=pass")]).is_ok());
        }
    }

    #[test]
    fn only_top_level_method_results_can_claim_pass() {
        let body = r#"relay.test (filter; spf=pass); dkim=fail reason="escaped \" ; dmarc=pass ("
            header.d=filter header.s=selector (arc=pass; (nested \) still here));
            x-spf=pass smtp.mailfrom=sender@example.test; spf=softfail"#
            .replace('\n', "\t");
        assert_eq!(
            evaluate(&[&body], &["FILTER; none"]),
            Ok(Plan {
                strip_before_ingress: 1,
                keep_local: 1
            })
        );
    }

    #[test]
    fn duplicate_ids_are_rejected_within_and_across_sources() {
        for result in [
            evaluate(&["relay; none", "RELAY (v) 1; dkim=fail"], &[]),
            evaluate(&[], &["filter; dkim=pass", "(x) FILTER; none"]),
            evaluate(&["FILTER; spf=pass"], &["filter; none"]),
            evaluate(&[], &["filter; spf=pass; AuthServ-ID=filter"]),
        ] {
            assert_eq!(result, Err(Denial::DuplicateAuthservId));
        }
        assert!(evaluate(&[], &["filter; dkim=pass; dkim=fail"]).is_ok());
    }

    #[test]
    fn malformed_or_ambiguous_input_never_yields_a_partial_plan() {
        for body in [
            "",
            "filter",
            "filter;",
            "filter;;spf=pass",
            "filter; none;",
            "filter; none; spf=pass",
            "filter; spf=pass; none",
            "filter; spf=pass;",
            "filter 2; spf=pass",
            "filter 11; none",
            "filter filter; none",
            "filter; filter; spf=pass",
            "filter; spf=fail dkim=pass",
            "filter; spf=pass authserv-id=filter",
            "filter; spf=pa(x)ss",
            "filter; s(x)pf=pass",
            "filter; spf/ =pass",
            "filter; dkim=",
            "filter; spf=\"pass\"",
            "filter; spf=pass header.d=",
            "filter; spf=fail (unfinished",
            "filter; none)",
            "filter; none (x\\)",
            "filter; dkim=pass reason=\"unclosed;",
            "filter; spf=fail reason=\"x\"junk",
            "filter; spf=pass reason=\"dangling\\",
            "fil(x)ter; none",
            "filter(x).evil; none",
            "\"filter\"; none",
            "filter.; none",
            "Authentication-Results: filter; spf=pass",
        ] {
            assert_eq!(
                evaluate(&["relay; none"], &["mx.example.test; none", body]),
                Err(Denial::InvalidHeader)
            );
        }
    }

    #[test]
    fn control_and_invisible_characters_are_rejected_even_when_escaped() {
        for ch in [
            '\0',
            '\u{1f}',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            for body in [
                format!("fil{ch}ter; spf=pass"),
                format!("filter; none (\\{ch})"),
                format!("filter; dkim=pass reason=\"{ch}\""),
            ] {
                assert_eq!(evaluate(&[], &[&body]), Err(Denial::InvalidHeader));
            }
            assert_eq!(
                evaluate(&[&format!("external; none ({ch})")], &[]),
                Err(Denial::InvalidHeader)
            );
        }
        assert!(evaluate(&[], &["filter\t;\tspf\t=\tpass\t(\t)"]).is_ok());
    }

    #[test]
    fn reject_invalid_configuration_instead_of_normalizing_it() {
        for id in [
            "",
            " ",
            " filter",
            "filter\t",
            "*.test",
            "a..test",
            ".test",
            "test.",
            "a-.test",
            "-a.test",
            "a_test",
            "123",
            "test.123",
            "tést",
            "a;none",
            &"a".repeat(64),
            &vec!["a".repeat(63); 4].join("."),
        ] {
            assert!(matches!(
                AuthResultsSpoofGuard::new(POLICY, &[id]),
                Err(Denial::InvalidPolicy)
            ));
        }
        for ids in [&[][..], &["filter", "FILTER"]] {
            assert!(matches!(
                AuthResultsSpoofGuard::new(POLICY, ids),
                Err(Denial::InvalidPolicy)
            ));
        }
        for n in [0, usize::MAX] {
            for bad in [
                Policy {
                    max_headers: n,
                    ..POLICY
                },
                Policy {
                    max_header_bytes: n,
                    ..POLICY
                },
                Policy {
                    max_total_bytes: n,
                    ..POLICY
                },
                Policy {
                    max_methods: n,
                    ..POLICY
                },
                Policy {
                    max_comment_depth: n,
                    ..POLICY
                },
            ] {
                assert!(matches!(
                    AuthResultsSpoofGuard::new(bad, TRUSTED),
                    Err(Denial::InvalidPolicy)
                ));
            }
        }
    }

    #[test]
    fn hard_count_limits_accept_the_last_slot_and_reject_the_next() -> Result<(), Denial> {
        let services: Vec<_> = (0..=MAX_TRUSTED_IDS).map(|i| format!("mx{i}")).collect();
        let mut ids: Vec<_> = services.iter().map(String::as_str).collect();
        assert!(matches!(
            AuthResultsSpoofGuard::new(POLICY, &ids),
            Err(Denial::InvalidPolicy)
        ));
        ids.pop();
        let guard = AuthResultsSpoofGuard::new(POLICY, &ids)?;
        let fields: Vec<_> = (0..=MAX_HEADERS)
            .map(|i| format!("relay{i}; none"))
            .collect();
        let mut external: Vec<_> = fields.iter().map(String::as_str).collect();
        assert_eq!(
            guard.evaluate(Headers {
                before_ingress: &external,
                local: &[]
            }),
            Err(Denial::TooManyHeaders)
        );
        external.pop();
        let plan = guard.evaluate(Headers {
            before_ingress: &external,
            local: &[],
        })?;
        assert_eq!(plan.strip_before_ingress, MAX_HEADERS);

        let mut field = format!("filter{}", "; dkim=fail".repeat(MAX_METHODS));
        assert!(evaluate(&[], &[&field]).is_ok());
        field.push_str("; spf=pass");
        assert_eq!(evaluate(&[], &[&field]), Err(Denial::TooManyMethods));
        Ok(())
    }

    #[test]
    fn comments_are_iterative_and_quotes_and_escapes_do_not_consume_depth() -> Result<(), Denial> {
        let guard = AuthResultsSpoofGuard::new(
            Policy {
                max_comment_depth: 2,
                ..POLICY
            },
            TRUSTED,
        )?;
        for body in [
            r#"filter (a(b\(\))) ; dkim=pass reason="(((;)))""#,
            "filter; dkim=pass ((x)) ((y))",
        ] {
            assert!(guard
                .evaluate(Headers {
                    before_ingress: &[],
                    local: &[body]
                })
                .is_ok());
        }
        for body in [
            "(((a))) relay; none",
            "relay; spf=fail (((x)))",
            "relay; none ((((",
        ] {
            assert_eq!(
                guard.evaluate(Headers {
                    before_ingress: &[body],
                    local: &[]
                }),
                Err(Denial::CommentTooDeep)
            );
        }
        let deep = format!("relay; none {}", "(".repeat(8192));
        assert_eq!(evaluate(&[&deep], &[]), Err(Denial::CommentTooDeep));
        Ok(())
    }

    #[test]
    fn budgets_include_stripped_fields_repeated_methods_and_padding() -> Result<(), Denial> {
        let headers = Headers {
            before_ingress: &["relay; x=fail; x=fail\t"],
            local: &["filter; spf=pass"],
        };
        let policy = Policy {
            max_headers: 2,
            max_header_bytes: headers.before_ingress[0].len(),
            max_total_bytes: headers.before_ingress[0].len() + headers.local[0].len(),
            max_methods: 3,
            ..POLICY
        };
        assert!(AuthResultsSpoofGuard::new(policy, TRUSTED)?
            .evaluate(headers)
            .is_ok());
        for (tight, denial) in [
            (
                Policy {
                    max_headers: 1,
                    ..policy
                },
                Denial::TooManyHeaders,
            ),
            (
                Policy {
                    max_header_bytes: policy.max_header_bytes - 1,
                    ..policy
                },
                Denial::HeaderTooLong,
            ),
            (
                Policy {
                    max_total_bytes: policy.max_total_bytes - 1,
                    ..policy
                },
                Denial::TotalBytesExceeded,
            ),
            (
                Policy {
                    max_methods: 2,
                    ..policy
                },
                Denial::TooManyMethods,
            ),
        ] {
            assert_eq!(
                AuthResultsSpoofGuard::new(tight, TRUSTED)?.evaluate(headers),
                Err(denial)
            );
        }
        Ok(())
    }

    #[test]
    fn outcomes_disclose_only_counts_or_fixed_codes() {
        let local = "filter; dkim=pass header.d=private.test header.s=secret (192.0.2.1)";
        let foreign = "other.test; dkim=pass header.s=secret";
        assert_eq!(
            format!("{:?}", evaluate(&[], &[local])),
            "Ok(Plan { strip_before_ingress: 0, keep_local: 1 })"
        );
        assert_eq!(
            format!("{:?}", evaluate(&[foreign], &[local])),
            "Err(ExternalPass)"
        );
    }
}
