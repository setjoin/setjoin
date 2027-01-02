//! DKIM verification admission (RFC 6376, 8301 and 8463). Run `preflight`
//! before DNS or hashing, then check the resolved key for each candidate.
//! Only successful cryptographic verification of the same signature and
//! message can authenticate a domain. Never turn a partial result into a pass.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::collections::BTreeMap;

pub const MAX_SIGNATURES: usize = 16;
pub const MAX_HEADER_BYTES: usize = 8192;
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_CANONICALIZER_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_SKEW_SECS: i64 = 3600;
const MAX_TAGS: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_signatures: usize,
    /// Aggregate work across signatures, including repeated canonicalizations.
    pub max_canonicalizer_bytes: usize,
    /// RFC 8301 minimum (1024) or the recommended 2048 bits.
    pub min_rsa_bits: u16,
    /// Tolerance for a future t=. Expiration remains a hard deadline.
    pub clock_skew_secs: i64,
    pub reject_partial: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_signatures: 8,
            max_canonicalizer_bytes: MAX_BODY_BYTES,
            min_rsa_bits: 2048,
            clock_skew_secs: 300,
            reject_partial: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidClock,
    NoSignatures,
    TooManySignatures,
    HeaderTooLong,
    InvalidHeader,
    DuplicateTag,
    MissingTag,
    InvalidDomain,
    InvalidSelector,
    UnsupportedAlgorithm,
    InvalidCanonicalization,
    InvalidTime,
    FutureSignature,
    Expired,
    InvalidBody,
    InvalidBodyLength,
    PartialBody,
    BudgetExceeded,
    WeakRsa,
    InvalidKey,
}

/// Algorithm and significant modulus bits from the validated DNS key.
/// Never infer key strength from b=, a claimed header size or DER padding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationKey {
    Rsa { modulus_bits: u16 },
    Ed25519,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum Coverage {
    Full,
    /// Diagnostic only, even if the signature verifies over the prefix.
    Partial,
}

/// One original field, in wire order. Domain and selector are untrusted
/// DNS lookup inputs. Omit them and all message data from diagnostics.
pub struct Candidate<'a> {
    domain: &'a str,
    selector: &'a str,
    algorithm: &'a str,
    signature_bytes: usize,
    min_rsa_bits: u16,
    coverage: Coverage,
}

impl<'a> Candidate<'a> {
    pub fn domain(&self) -> &'a str {
        self.domain
    }

    pub fn selector(&self) -> &'a str {
        self.selector
    }

    /// Supply the validated public key type for this exact d= and s=.
    pub fn admit_key(&self, key: VerificationKey) -> Result<Coverage, Denial> {
        match (self.algorithm, key) {
            ("rsa-sha256", VerificationKey::Rsa { modulus_bits }) => {
                if modulus_bits < self.min_rsa_bits {
                    return Err(Denial::WeakRsa);
                }
                if modulus_bits > 8192
                    || usize::from(modulus_bits.div_ceil(8)) != self.signature_bytes
                {
                    return Err(Denial::InvalidKey);
                }
            }
            ("ed25519-sha256", VerificationKey::Ed25519) => {}
            _ => return Err(Denial::InvalidKey),
        }
        Ok(self.coverage)
    }
}

/// Supply every unfolded DKIM-Signature value, including malformed fields
/// and duplicates, and the complete, undecoded body. Times are UTC Unix
/// seconds. A failure discards the entire plan. Never retry a smaller set.
pub fn preflight<'a>(
    policy: Policy,
    now: i64,
    headers: &[&'a str],
    body: &[u8],
) -> Result<Vec<Candidate<'a>>, Denial> {
    if !(1..=MAX_SIGNATURES).contains(&policy.max_signatures)
        || !(1..=MAX_CANONICALIZER_BYTES).contains(&policy.max_canonicalizer_bytes)
        || !matches!(policy.min_rsa_bits, 1024 | 2048)
        || !(0..=MAX_SKEW_SECS).contains(&policy.clock_skew_secs)
    {
        return Err(Denial::InvalidPolicy);
    }
    let latest = now
        .checked_add(policy.clock_skew_secs)
        .filter(|_| now >= 0 && jiff::Timestamp::from_second(now).is_ok())
        .ok_or(Denial::InvalidClock)?;
    if headers.is_empty() {
        return Err(Denial::NoSignatures);
    }
    if headers.len() > policy.max_signatures {
        return Err(Denial::TooManySignatures);
    }
    if headers.iter().any(|value| value.len() > MAX_HEADER_BYTES) {
        return Err(Denial::HeaderTooLong);
    }

    // Charge the complete input per field before scanning. Neither a tiny
    // l= nor elided whitespace or trailing blank lines can buy more work.
    body.len()
        .checked_mul(headers.len())
        .filter(|&n| body.len() <= MAX_BODY_BYTES && n <= policy.max_canonicalizer_bytes)
        .ok_or(Denial::BudgetExceeded)?;
    let mut cached_lengths = None;
    let mut work = 0usize;
    let mut candidates = Vec::new();
    candidates
        .try_reserve_exact(headers.len())
        .map_err(|_| Denial::BudgetExceeded)?;
    for &header in headers {
        let tags = parse_tags(header)?;
        let required = |name: &str| tags.get(name).copied().ok_or(Denial::MissingTag);
        let algorithm = required("a")?;
        if !matches!(algorithm, "rsa-sha256" | "ed25519-sha256") {
            return Err(Denial::UnsupportedAlgorithm);
        }
        let domain = required("d")?;
        let selector = required("s")?;
        check_owner(domain, selector)?;
        check_time(&tags, now, latest)?;
        check_signed_headers(required("h")?)?;
        if decoded_len(required("bh")?)? != 32 {
            return Err(Denial::InvalidHeader);
        }
        let signature_bytes = decoded_len(required("b")?)?;
        // Reject impossible encodings before requesting a key. An RSA
        // signature's width alone cannot establish the modulus bit count.
        match (algorithm, signature_bytes) {
            ("rsa-sha256", 128..=1024) | ("ed25519-sha256", 64) => {}
            _ => return Err(Denial::InvalidHeader),
        }
        let lengths = match &cached_lengths {
            Some(lengths) => lengths,
            None => cached_lengths.insert(body_lengths(body)?),
        };
        let canonical = lengths.for_tag(tags.get("c").copied().unwrap_or("simple"))?;
        // Include CRLF expansion when the canonical form exceeds raw input.
        work = work
            .checked_add(canonical.max(body.len()))
            .filter(|&n| n <= policy.max_canonicalizer_bytes)
            .ok_or(Denial::BudgetExceeded)?;
        let coverage = body_coverage(tags.get("l").copied(), canonical, policy.reject_partial)?;
        candidates.push(Candidate {
            domain,
            selector,
            algorithm,
            signature_bytes,
            min_rsa_bits: policy.min_rsa_bits,
            coverage,
        });
    }
    Ok(candidates)
}

fn body_coverage(
    length: Option<&str>,
    canonical: usize,
    reject_partial: bool,
) -> Result<Coverage, Denial> {
    let Some(value) = length else {
        return Ok(Coverage::Full);
    };
    let signed = decimal(value, 76)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(Denial::InvalidBodyLength)?;
    if signed > canonical {
        return Err(Denial::InvalidBodyLength);
    }
    // Never conflate an explicit zero with the verifier's absent l=
    // sentinel, even when the relaxed canonical body is empty.
    if signed != 0 && signed == canonical {
        Ok(Coverage::Full)
    } else if reject_partial {
        Err(Denial::PartialBody)
    } else {
        Ok(Coverage::Partial)
    }
}

fn parse_tags(value: &str) -> Result<BTreeMap<&str, &str>, Denial> {
    if !value.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~')) {
        return Err(Denial::InvalidHeader);
    }
    let value = value.trim();
    let mut tags = BTreeMap::new();
    for pair in value.strip_suffix(';').unwrap_or(value).split(';') {
        let (name, data) = pair.split_once('=').ok_or(Denial::InvalidHeader)?;
        let (name, data) = (name.trim(), data.trim());
        // Restrict extensions to lowercase names too, so no case-insensitive
        // downstream parser can reinterpret an alias as a second l= or a=.
        if tags.len() >= MAX_TAGS
            || !name.starts_with(|c: char| c.is_ascii_lowercase())
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || data.is_empty()
        {
            return Err(Denial::InvalidHeader);
        }
        if tags.insert(name, data).is_some() {
            return Err(Denial::DuplicateTag);
        }
    }
    if tags.get("v") != Some(&"1") {
        return Err(Denial::InvalidHeader);
    }
    Ok(tags)
}

fn check_signed_headers(value: &str) -> Result<(), Denial> {
    let mut from = false;
    for field in value.split(':').map(str::trim) {
        if field.is_empty() || !field.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Denial::InvalidHeader);
        }
        from |= field.eq_ignore_ascii_case("from");
    }
    from.then_some(()).ok_or(Denial::InvalidHeader)
}

// A 1024-byte RSA signature needs at most 1368 base64 characters.
fn decoded_len(value: &str) -> Result<usize, Denial> {
    let mut encoded = [0; 1368];
    let mut count = 0usize;
    for byte in value.bytes().filter(|b| !b.is_ascii_whitespace()) {
        *encoded.get_mut(count).ok_or(Denial::InvalidHeader)? = byte;
        count = count.checked_add(1).ok_or(Denial::InvalidHeader)?;
    }
    let input = encoded.get(..count).ok_or(Denial::InvalidHeader)?;
    STANDARD
        .decode_slice(input, &mut [0; 1024])
        .map_err(|_| Denial::InvalidHeader)
}

fn check_owner(domain: &str, selector: &str) -> Result<(), Denial> {
    fn valid_label(label: &str) -> bool {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }
    if domain.len() > 253
        || !domain.contains('.')
        || !domain.split('.').all(valid_label)
        || !matches!(url::Host::parse(domain), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(domain))
    {
        return Err(Denial::InvalidDomain);
    }
    if !selector.split('.').all(valid_label)
        || selector
            .len()
            .checked_add("._domainkey.".len())
            .and_then(|n| n.checked_add(domain.len()))
            .is_none_or(|n| n > 253)
    {
        return Err(Denial::InvalidSelector);
    }
    Ok(())
}

fn decimal(value: &str, max_digits: usize) -> Option<i64> {
    if value.len() > max_digits || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn check_time(tags: &BTreeMap<&str, &str>, now: i64, latest: i64) -> Result<(), Denial> {
    let timestamp = |name: &str| {
        tags.get(name)
            .map(|v| decimal(v, 12).ok_or(Denial::InvalidTime))
            .transpose()
    };
    let signed = timestamp("t")?;
    let expires = timestamp("x")?;
    if let Some(end) = expires {
        if signed.is_some_and(|start| start >= end) {
            return Err(Denial::InvalidTime);
        }
        if now >= end {
            return Err(Denial::Expired);
        }
    }
    if signed.is_some_and(|t| t > latest) {
        return Err(Denial::FutureSignature);
    }
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
struct BodyLengths {
    simple: usize,
    relaxed: usize,
}

impl BodyLengths {
    fn for_tag(&self, value: &str) -> Result<usize, Denial> {
        // A single algorithm names header canonicalization only.
        let (header, body) = value.split_once('/').unwrap_or((value, "simple"));
        if !matches!(header.trim(), "simple" | "relaxed") {
            return Err(Denial::InvalidCanonicalization);
        }
        match body.trim() {
            "simple" => Ok(self.simple),
            "relaxed" => Ok(self.relaxed),
            _ => Err(Denial::InvalidCanonicalization),
        }
    }
}

// RFC 6376 §3.4. Count octets through the last nonempty line in each
// mode. Empty lines inside the body still count. Accept LF or wire CRLF
// and supply the final CRLF for a nonterminated line.
fn body_lengths(body: &[u8]) -> Result<BodyLengths, Denial> {
    let mut result = BodyLengths {
        simple: 2,
        relaxed: 0,
    };
    let (mut simple, mut relaxed) = (0usize, 0usize);
    for line in body.split_inclusive(|&b| b == b'\n') {
        let line = match line.strip_suffix(b"\n") {
            Some(line) => line.strip_suffix(b"\r").unwrap_or(line),
            None => line,
        };
        simple = simple
            .checked_add(line.len())
            .and_then(|n| n.checked_add(2))
            .ok_or(Denial::BudgetExceeded)?;
        if !line.is_empty() {
            result.simple = simple;
        }
        let start = relaxed;
        let mut space = false;
        for &byte in line {
            match byte {
                b'\r' => return Err(Denial::InvalidBody),
                b' ' | b'\t' => space = true,
                _ => {
                    relaxed = relaxed
                        .checked_add(if space { 2 } else { 1 })
                        .ok_or(Denial::BudgetExceeded)?;
                    space = false;
                }
            }
        }
        let nonempty = relaxed != start;
        relaxed = relaxed.checked_add(2).ok_or(Denial::BudgetExceeded)?;
        if nonempty {
            result.relaxed = relaxed;
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const NOW: i64 = 1000;
    const RSA: VerificationKey = VerificationKey::Rsa { modulus_bits: 2048 };

    fn header(algorithm: &str, bytes: usize, extra: &str) -> String {
        let bh = STANDARD.encode([1; 32]);
        let signature = STANDARD.encode(vec![2; bytes]);
        format!(
            "v=1;\ta={algorithm}; d=Example.test; s=a.b; h=From\t:Subject; bh={bh}; b={signature}; {extra}"
        )
    }

    fn rsa(extra: &str) -> String {
        header("rsa-sha256", 256, extra)
    }

    fn check(
        policy: Policy,
        value: &str,
        body: &[u8],
        key: VerificationKey,
    ) -> Result<Coverage, Denial> {
        let plan = preflight(policy, NOW, &[value], body)?;
        let [candidate] = plan.as_slice() else {
            return Err(NoSignatures);
        };
        candidate.admit_key(key)
    }

    fn strict(extra: &str, body: &[u8]) -> Result<Coverage, Denial> {
        check(Policy::default(), &rsa(extra), body, RSA)
    }

    #[test]
    fn compares_canonical_octets_and_detects_unsigned_suffixes() {
        let body = b"ok\r\n\r\n";
        assert_eq!(strict("", body), Ok(Coverage::Full));
        assert_eq!(strict("l=4", body), Ok(Coverage::Full));
        assert_eq!(strict("l=4", b"ok\r\nadded"), Err(PartialBody));
        assert_eq!(strict("l=5", body), Err(InvalidBodyLength));
        assert_eq!(strict("l=0", b""), Err(PartialBody));
        assert_eq!(strict("c=relaxed/relaxed; l=0", b""), Err(PartialBody));
        let body = b" \tA  B\t\r\n \t\r\n";
        assert_eq!(strict("c=relaxed; l=6", body), Err(PartialBody));
        assert_eq!(strict("c=simple / relaxed; l=6", body), Ok(Coverage::Full));
        assert_eq!(
            strict("c=simple/relaxed; l=7", body),
            Err(InvalidBodyLength)
        );
        assert_eq!(strict("l=4", "é".as_bytes()), Ok(Coverage::Full));
    }

    #[test]
    fn diagnostic_mode_cannot_silently_promote_a_partial_signature() {
        let report = Policy {
            reject_partial: false,
            ..Policy::default()
        };
        for length in ["0", "1", "0004"] {
            let value = rsa(&format!("l={length}"));
            assert_eq!(
                check(report, &value, b"ok\r\nadded", RSA),
                Ok(Coverage::Partial)
            );
            assert_eq!(
                check(report, &value, b"ok\r\nadded", VerificationKey::Ed25519),
                Err(InvalidKey)
            );
        }
        for bad in [
            "-1",
            "+1",
            "1 0",
            "9",
            "18446744073709551616",
            &"0".repeat(77),
        ] {
            assert_eq!(
                check(report, &rsa(&format!("l={bad}")), b"ok", RSA),
                Err(InvalidBodyLength)
            );
        }
    }

    #[test]
    fn canonicalization_preserves_interior_blank_lines_and_final_crlf() {
        for (body, simple, relaxed) in [
            (&b""[..], 2, 0),
            (b"\r\n\r\n", 2, 0),
            (b" \t\r\n", 4, 0),
            (b"X\n\nY", 8, 8),
            (
                b"\r\nA\t  B \r\n \r\nC\r\n\r\n",
                b"\r\nA\t  B \r\n \r\nC\r\n".len(),
                b"\r\nA B\r\n\r\nC\r\n".len(),
            ),
            (b"\xff\t\t", 5, 3),
        ] {
            assert_eq!(body_lengths(body), Ok(BodyLengths { simple, relaxed }));
        }
        assert_eq!(strict("", b"abc\rdef"), Err(InvalidBody));
        for bad in ["other/simple", "simple/", "relaxed/simple/relaxed"] {
            assert_eq!(
                strict(&format!("c={bad}"), b""),
                Err(InvalidCanonicalization)
            );
        }
    }

    #[test]
    fn count_every_field_before_parsing_and_discard_incomplete_plans() -> Result<(), Denial> {
        let policy = Policy {
            max_signatures: 2,
            ..Policy::default()
        };
        let value = rsa("");
        let plan = preflight(policy, NOW, &[&value, &value], b"")?;
        assert_eq!(plan.len(), 2);
        for candidate in plan {
            assert_eq!(
                (candidate.domain(), candidate.selector()),
                ("Example.test", "a.b")
            );
            assert_eq!(candidate.admit_key(RSA), Ok(Coverage::Full));
        }
        assert_eq!(
            preflight(policy, NOW, &[&value, &value, ""], b"").err(),
            Some(TooManySignatures)
        );
        assert_eq!(
            preflight(policy, NOW, &[&value, &rsa("l=1")], b"ok").err(),
            Some(PartialBody)
        );
        assert_eq!(preflight(policy, NOW, &[], b"").err(), Some(NoSignatures));
        Ok(())
    }

    #[test]
    fn keeps_each_signatures_canonicalization_and_coverage_separate() -> Result<(), Denial> {
        let policy = Policy {
            reject_partial: false,
            ..Policy::default()
        };
        let simple = rsa("l=3");
        let relaxed = rsa("c=relaxed/relaxed; l=3");
        let plan = preflight(policy, NOW, &[&simple, &relaxed], b"x \t\r\n")?;
        let results = plan
            .iter()
            .map(|candidate| candidate.admit_key(RSA))
            .collect::<Vec<_>>();
        assert_eq!(results, [Ok(Coverage::Partial), Ok(Coverage::Full)]);
        Ok(())
    }

    #[test]
    fn budget_charges_full_input_and_canonical_expansion_per_signature() {
        let policy = Policy {
            max_canonicalizer_bytes: 8,
            ..Policy::default()
        };
        let value = rsa("");
        assert!(preflight(policy, NOW, &[&value, &value], b"ab").is_ok());
        assert_eq!(
            preflight(policy, NOW, &[&value, &value], b"abc").err(),
            Some(BudgetExceeded)
        );
        assert_eq!(
            preflight(policy, NOW, &[&value, &value], b"abc\r\n").err(),
            Some(BudgetExceeded)
        );
        assert_eq!(
            check(policy, &rsa("c=relaxed/relaxed; l=1"), b"a        ", RSA),
            Err(BudgetExceeded)
        );
        assert_eq!(
            check(policy, &rsa("l=1"), b"\r\n\r\n\r\n\r\n\r\n", RSA),
            Err(BudgetExceeded)
        );
    }

    #[test]
    fn policy_and_clock_are_checked_even_for_empty_input() {
        let p = Policy::default();
        for invalid in [
            Policy {
                max_signatures: 0,
                ..p
            },
            Policy {
                max_signatures: MAX_SIGNATURES + 1,
                ..p
            },
            Policy {
                max_canonicalizer_bytes: 0,
                ..p
            },
            Policy {
                max_canonicalizer_bytes: usize::MAX,
                ..p
            },
            Policy {
                min_rsa_bits: 512,
                ..p
            },
            Policy {
                min_rsa_bits: 0,
                ..p
            },
            Policy {
                clock_skew_secs: -1,
                ..p
            },
            Policy {
                clock_skew_secs: MAX_SKEW_SECS + 1,
                ..p
            },
        ] {
            assert_eq!(preflight(invalid, NOW, &[], b"").err(), Some(InvalidPolicy));
        }
        for now in [-1, i64::MAX - MAX_SKEW_SECS, i64::MAX] {
            assert_eq!(preflight(p, now, &[], b"").err(), Some(InvalidClock));
        }
        let no_skew = Policy {
            clock_skew_secs: 0,
            ..p
        };
        assert_eq!(
            preflight(no_skew, i64::MAX, &[], b"").err(),
            Some(InvalidClock)
        );
    }

    #[test]
    fn enforces_utc_skew_order_and_hard_expiry() {
        for extra in ["t=0", "t=1300", "x=1001", "t=999;x=1001"] {
            assert_eq!(strict(extra, b""), Ok(Coverage::Full));
        }
        assert_eq!(strict("t=1301", b""), Err(FutureSignature));
        for expired in ["x=0", "x=999", "x=1000"] {
            assert_eq!(strict(expired, b""), Err(Expired));
        }
        for bad in [
            "t=-1",
            "x=-1",
            "t=+1",
            "x=1234567890123",
            "t=1001;x=1001",
            "t=1100;x=1099",
        ] {
            assert_eq!(strict(bad, b""), Err(InvalidTime));
        }
    }

    #[test]
    fn pins_digest_key_type_and_significant_rsa_bits() {
        let p = Policy::default();
        let legacy = Policy {
            min_rsa_bits: 1024,
            ..p
        };
        for bad in ["rsa-sha1", "RSA-SHA1", "ed25519-sha1", "unknown"] {
            assert_eq!(
                check(legacy, &header(bad, 256, ""), b"", RSA),
                Err(UnsupportedAlgorithm)
            );
        }
        let rsa_key = |modulus_bits| VerificationKey::Rsa { modulus_bits };
        let small = header("rsa-sha256", 128, "");
        assert_eq!(check(p, &small, b"", rsa_key(1024)), Err(WeakRsa));
        assert_eq!(check(legacy, &small, b"", rsa_key(1023)), Err(WeakRsa));
        assert_eq!(
            check(legacy, &small, b"", rsa_key(1024)),
            Ok(Coverage::Full)
        );
        assert_eq!(check(legacy, &small, b"", RSA), Err(InvalidKey));
        assert_eq!(check(p, &rsa(""), b"", rsa_key(2047)), Err(WeakRsa));
        assert_eq!(check(p, &rsa(""), b"", rsa_key(8193)), Err(InvalidKey));
        let ed = header("ed25519-sha256", 64, "");
        assert_eq!(
            check(p, &ed, b"", VerificationKey::Ed25519),
            Ok(Coverage::Full)
        );
        assert_eq!(check(p, &ed, b"", RSA), Err(InvalidKey));
        let largest = header("rsa-sha256", 1024, "");
        assert_eq!(check(p, &largest, b"", rsa_key(8192)), Ok(Coverage::Full));
        for bad in [
            header("rsa-sha256", 1025, ""),
            header("ed25519-sha256", 63, ""),
        ] {
            assert_eq!(preflight(p, NOW, &[&bad], b"").err(), Some(InvalidHeader));
        }
    }

    #[test]
    fn rejects_non_dns_owners_and_emits_only_fixed_reasons() {
        for domain in [
            "example",
            "e..test",
            "-e.test",
            "e.test.",
            "e.test:25",
            "e%2etest",
            "192.0.2.1",
            "0xc0.0x00.0x02.0x01",
            "0xc0000201",
            "xn--a.test",
            "e\tx.test",
        ] {
            let value = rsa("").replace("Example.test", domain);
            let denial = check(Policy::default(), &value, b"private", RSA);
            assert_eq!(denial, Err(InvalidDomain));
            assert_eq!(format!("{denial:?}"), "Err(InvalidDomain)");
        }
        for selector in ["a..b", "-a", &"s".repeat(64)] {
            let value = rsa("").replace("s=a.b", &format!("s={selector}"));
            assert_eq!(
                check(Policy::default(), &value, b"", RSA),
                Err(InvalidSelector)
            );
        }
    }

    #[test]
    fn requires_exactly_one_version_one_tag_in_any_position() {
        let value = rsa("").replacen("v=1;", "", 1);
        let verify = |header: &str| check(Policy::default(), header, b"", RSA);
        assert_eq!(verify(&format!("{value}v=1")), Ok(Coverage::Full));
        assert_eq!(verify(&value), Err(InvalidHeader));
        assert_eq!(verify(&format!("{value}v=2")), Err(InvalidHeader));
        assert_eq!(verify(&format!("{value}v=1; v=1")), Err(DuplicateTag));
    }

    #[test]
    fn rejects_duplicate_injected_and_malformed_tags() {
        for extra in [
            "a=rsa-sha1",
            "l=1;l=2",
            "d=other.test",
            "t=0;t=1",
            "ext=a;ext=b",
        ] {
            assert_eq!(strict(extra, b""), Err(DuplicateTag));
        }
        for extra in ["L=0", "l=", "l=2;;", "t=1\r\n l=1", "i=x\u{200b}", "z=\0"] {
            assert_eq!(strict(extra, b""), Err(InvalidHeader));
        }
        for bad in [
            rsa("").replace("v=1", "v=2"),
            rsa("").replace("From", "Date"),
            rsa("").replace("bh=", "bh=!!!"),
            rsa("").replace("b=", "b=!"),
        ] {
            assert_eq!(check(Policy::default(), &bad, b"", RSA), Err(InvalidHeader));
        }
        assert_eq!(check(Policy::default(), "v=1", b"", RSA), Err(MissingTag));
        assert_eq!(
            strict(&"a".repeat(MAX_HEADER_BYTES), b""),
            Err(HeaderTooLong)
        );
        let extensions = (0..MAX_TAGS)
            .map(|n| format!("ext{n}=1;"))
            .collect::<String>();
        assert_eq!(strict(&extensions, b""), Err(InvalidHeader));
    }
}
