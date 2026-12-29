//! RFC 6376 admission before DNS or signature verification. Supply the complete
//! unfolded field list in wire order, including duplicates, and the original
//! undecoded body. Never retry a subset. Only cryptographic verification of
//! the same original message can authenticate a signer.
#![forbid(unsafe_code)]

use crate::dkim_body_hash_cap_guard as dkim;
pub use dkim::{MAX_HEADER_BYTES, MAX_SIGNATURES, MAX_SKEW_SECS};

pub const MAX_FIELDS: usize = 1024;
pub const MAX_HEADER_BLOCK_BYTES: usize = 1024 * 1024;
pub const MAX_COPIED_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Forbid even an explicit l= that currently covers the whole body.
    pub strict: bool,
    pub max_signatures: usize,
    /// Aggregate encoded z= bytes, including whitespace. Zero forbids copies.
    pub max_copied_bytes: usize,
    /// Applies only to future t=. The x= deadline is exclusive.
    pub clock_skew_secs: i64,
    /// Require a signed Subject even when there are no duplicates.
    pub require_subject: bool,
    /// Require a signed Date even when there are no duplicates.
    pub require_date: bool,
}

impl Default for Policy {
    fn default() -> Self {
        let defaults = dkim::Policy::default();
        Self {
            strict: true,
            max_signatures: defaults.max_signatures,
            max_copied_bytes: 1024,
            clock_skew_secs: defaults.clock_skew_secs,
            require_subject: false,
            require_date: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    HeaderLimit,
    InvalidHeader,
    NoSignatures,
    TooManySignatures,
    Capacity,
    MissingRequiredHeader,
    UnsignedHeader,
    BodyLengthForbidden,
    CopiedHeaderLimit,
    InvalidCopy,
    InvalidEncoding,
    Signature(dkim::Denial),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum Admission {
    ReadyForVerification,
    /// At least one signature specifies l=. Never promote this to a pass.
    DiagnosticOnly,
}

/// Retain one guard per receiving context across checks. Only a trusted UTC
/// clock in Unix seconds advances the floor, never a sender's t= or x=.
#[derive(Default)]
pub struct Guard {
    last_now: i64,
}

impl Guard {
    /// Check every signature against the same message. A valid receiver
    /// clock advances even on denial, except for invalid policy settings.
    pub fn check(
        &mut self,
        policy: Policy,
        now: i64,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Admission, Denial> {
        if !(1..=MAX_SIGNATURES).contains(&policy.max_signatures)
            || policy.max_copied_bytes > MAX_COPIED_BYTES
            || !(0..=MAX_SKEW_SECS).contains(&policy.clock_skew_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        // A rejected message (including an expired signature) cannot be
        // replayed by rolling back an otherwise valid receiver clock.
        self.last_now = now;

        let (actual, signatures) = inventory(headers, policy.max_signatures)?;
        let mut remaining = policy.max_copied_bytes;
        let mut admission = Admission::ReadyForVerification;
        for &signature in &signatures {
            check_tags(signature, policy, &actual, &mut remaining, &mut admission)?;
        }

        // Enforce tag grammar and uniqueness (including extensions), DNS
        // owner and base64 bounds, simple/relaxed c= for both components,
        // t= and x= ordering, and l= against the canonical body length.
        let limits = dkim::Policy {
            max_signatures: policy.max_signatures,
            clock_skew_secs: policy.clock_skew_secs,
            reject_partial: policy.strict,
            ..dkim::Policy::default()
        };
        dkim::preflight(limits, now, &signatures, body).map_err(Denial::Signature)?;
        Ok(admission)
    }
}

#[derive(Default)]
struct Counts {
    from: usize,
    subject: usize,
    date: usize,
}

impl Counts {
    fn record(&mut self, name: &str) -> Result<(), Denial> {
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
            return Err(Denial::InvalidHeader);
        }
        let count = if name.eq_ignore_ascii_case("from") {
            &mut self.from
        } else if name.eq_ignore_ascii_case("subject") {
            &mut self.subject
        } else if name.eq_ignore_ascii_case("date") {
            &mut self.date
        } else {
            return Ok(());
        };
        *count = count.checked_add(1).ok_or(Denial::HeaderLimit)?;
        Ok(())
    }

    fn check_coverage(&self, signed: &str, policy: Policy) -> Result<(), Denial> {
        let mut covered = Self::default();
        for name in signed.split(':') {
            covered.record(name.trim_ascii())?;
        }
        // RFC 6376 selects matching occurrences from the bottom up. Each
        // signature must independently cover all protected duplicates.
        for (actual, listed, required) in [
            (self.from, covered.from, true),
            (self.subject, covered.subject, policy.require_subject),
            (self.date, covered.date, policy.require_date),
        ] {
            if required && actual == 0 {
                return Err(Denial::MissingRequiredHeader);
            }
            if (required || actual > 1) && listed < actual {
                return Err(Denial::UnsignedHeader);
            }
        }
        Ok(())
    }
}

fn inventory<'a>(
    headers: &[(&str, &'a str)],
    max_signatures: usize,
) -> Result<(Counts, Vec<&'a str>), Denial> {
    if headers.len() > MAX_FIELDS {
        return Err(Denial::HeaderLimit);
    }
    let mut signatures = Vec::new();
    signatures
        .try_reserve_exact(max_signatures)
        .map_err(|_| Denial::Capacity)?;
    let mut actual = Counts::default();
    let mut total = 0usize;
    for &(name, value) in headers {
        total = total
            .checked_add(name.len())
            .and_then(|n| n.checked_add(value.len()))
            .and_then(|n| n.checked_add(3)) // colon and CRLF
            .filter(|&n| {
                n <= MAX_HEADER_BLOCK_BYTES && name.len() <= 998 && value.len() <= MAX_HEADER_BYTES
            })
            .ok_or(Denial::HeaderLimit)?;
        actual.record(name)?;
        if name.eq_ignore_ascii_case("dkim-signature") {
            if signatures.len() >= max_signatures {
                return Err(Denial::TooManySignatures);
            }
            signatures.push(value);
        } else if !safe_value(value) {
            return Err(Denial::InvalidHeader);
        }
    }
    if signatures.is_empty() {
        return Err(Denial::NoSignatures);
    }
    Ok((actual, signatures))
}

fn safe_value(value: &str) -> bool {
    !value.chars().any(|c| {
        (c.is_control() && c != '\t')
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
                | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
                | '\u{115f}' | '\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
            )
    })
}

// Apply the additional restrictions before spending work on the body. The
// shared parser checks the same original values, including every extension.
fn check_tags(
    signature: &str,
    policy: Policy,
    actual: &Counts,
    remaining: &mut usize,
    admission: &mut Admission,
) -> Result<(), Denial> {
    if !signature.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~')) {
        return Err(Denial::InvalidHeader);
    }
    let mut pairs = signature.split(';').enumerate().peekable();
    while let Some((index, pair)) = pairs.next() {
        if pairs.peek().is_none() && pair.trim_ascii().is_empty() {
            break;
        }
        let (tag, raw) = pair.split_once('=').ok_or(Denial::InvalidHeader)?;
        let tag = tag.trim_ascii();
        if index == 0 && tag != "v" {
            return Err(Denial::InvalidHeader);
        }
        match tag {
            "l" if policy.strict => return Err(Denial::BodyLengthForbidden),
            "l" => *admission = Admission::DiagnosticOnly,
            "z" => {
                *remaining = remaining
                    .checked_sub(raw.len())
                    .ok_or(Denial::CopiedHeaderLimit)?;
                // Decoding can only shrink the input. Reuse one allocation
                // even if the sender packs many tiny copies into one tag.
                let mut decoded = Vec::new();
                decoded
                    .try_reserve_exact(raw.len())
                    .map_err(|_| Denial::Capacity)?;
                for copy in raw.split('|') {
                    decoded.clear();
                    check_copy(copy.trim_ascii(), &mut decoded)?;
                }
            }
            "h" => actual.check_coverage(raw, policy)?,
            // In canonical base64 an all-zero buffer contains only A and
            // padding. The shared parser enforces padding and decoded sizes.
            "bh" | "b" if raw.bytes().all(|b| matches!(b, b'A' | b'=' | b' ' | b'\t')) => {
                return Err(Denial::InvalidEncoding);
            }
            _ => {}
        }
    }
    Ok(())
}

// RFC 6376 DKIM-Quoted-Printable. Charge the wire bytes first, then check
// the decoded copy as a single unfolded field. Never interpret encoded words.
fn check_copy(copy: &str, decoded: &mut Vec<u8>) -> Result<(), Denial> {
    let (name, value) = copy.split_once(':').ok_or(Denial::InvalidCopy)?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Denial::InvalidCopy);
    }
    let mut bytes = value.bytes().filter(|&b| !matches!(b, b' ' | b'\t'));
    while let Some(byte) = bytes.next() {
        let byte = if byte == b'=' {
            let mut digit = || {
                bytes
                    .next()
                    .and_then(|b| char::from(b).to_digit(16))
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or(Denial::InvalidCopy)
            };
            (digit()? << 4) | digit()?
        } else {
            byte
        };
        decoded.push(byte);
    }
    let text = std::str::from_utf8(decoded).map_err(|_| Denial::InvalidCopy)?;
    safe_value(text).then_some(()).ok_or(Denial::InvalidCopy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use Admission::*;
    use Denial::*;

    const NOW: i64 = 1_000;
    const FROM: (&str, &str) = ("From", "Author <sender@example.test>");
    const SIG: &str = "DKIM-Signature";

    fn signature(signed: &str, extra: &str) -> String {
        let hash = STANDARD.encode([1; 32]);
        let sig = STANDARD.encode([2; 64]);
        format!("v=1;\ta=ed25519-sha256; d=example.test; s=private; h={signed}; bh={hash}; b={sig}; {extra}")
    }

    fn check(policy: Policy, headers: &[(&str, &str)]) -> Result<Admission, Denial> {
        Guard::default().check(policy, NOW, headers, b"ok\r\n")
    }

    fn one(extra: &str) -> Result<Admission, Denial> {
        check(Policy::default(), &[FROM, (SIG, &signature("From", extra))])
    }

    #[test]
    fn explicit_lengths_never_become_full_admissions() {
        let diagnostic = Policy {
            strict: false,
            ..Policy::default()
        };
        for length in ["0", "1", "0004"] {
            let extra = format!("l \t= {length}");
            assert_eq!(one(&extra), Err(BodyLengthForbidden));
            let full = signature("from", "");
            let limited = signature("from", &extra);
            for pair in [(&limited, &full), (&full, &limited)] {
                assert_eq!(
                    check(diagnostic, &[FROM, (SIG, pair.0), (SIG, pair.1)]),
                    Ok(DiagnosticOnly)
                );
            }
        }
        for length in ["+1", "-0", "1 2", "5", "18446744073709551616"] {
            let sig = signature("from", &format!("l={length}"));
            assert_eq!(
                check(diagnostic, &[FROM, (SIG, &sig)]),
                Err(Signature(dkim::Denial::InvalidBodyLength))
            );
        }
        for bad in ["L=0", "l=", "l=1;l=2", "l=1\r\n"] {
            assert!(one(bad).is_err());
        }
    }

    #[test]
    fn counts_every_signature_before_parsing_and_never_returns_a_prefix() {
        let p = Policy {
            max_signatures: 2,
            ..Policy::default()
        };
        let good = signature("from", "");
        let field = (SIG, good.as_str());
        assert_eq!(check(p, &[FROM]), Err(NoSignatures));
        assert_eq!(check(p, &[field, FROM, field]), Ok(ReadyForVerification));
        assert_eq!(
            check(p, &[("dKiM-sIGnAtUrE", ""), field, FROM, field]),
            Err(TooManySignatures)
        );
        assert_eq!(
            check(p, &[field, FROM, (SIG, &signature("from", "l=0"))]),
            Err(BodyLengthForbidden)
        );
        assert_eq!(check(p, &vec![FROM; MAX_FIELDS + 1]), Err(HeaderLimit));
        let long = "a".repeat(MAX_HEADER_BYTES + 1);
        assert_eq!(check(p, &[FROM, (SIG, &long)]), Err(HeaderLimit));
        let value = "a".repeat(MAX_HEADER_BYTES);
        let mut headers = vec![("X", value.as_str()); MAX_HEADER_BLOCK_BYTES / MAX_HEADER_BYTES];
        headers.extend([FROM, field]);
        assert_eq!(check(p, &headers), Err(HeaderLimit));
    }

    #[test]
    fn from_is_always_required_and_policy_can_require_more() {
        let p = Policy::default();
        let from = signature("from", "");
        let all = signature("Subject:FROM:DATE", "");
        assert_eq!(check(p, &[(SIG, &all)]), Err(MissingRequiredHeader));
        assert_eq!(
            check(p, &[FROM, (SIG, &signature("subject", ""))]),
            Err(UnsignedHeader)
        );
        let strict = Policy {
            require_date: true,
            require_subject: true,
            ..p
        };
        let subject = ("Subject", "Hello");
        let date = ("Date", "Mon, 1 Jun 2026 01:02:03 +0000");
        for present in [subject, date] {
            assert_eq!(
                check(strict, &[FROM, present, (SIG, &all)]),
                Err(MissingRequiredHeader)
            );
        }
        assert_eq!(
            check(strict, &[FROM, subject, date, (SIG, &from)]),
            Err(UnsignedHeader)
        );
        assert_eq!(
            check(strict, &[FROM, subject, date, (SIG, &all)]),
            Ok(ReadyForVerification)
        );
    }

    #[test]
    fn every_signature_must_cover_duplicates_independently() {
        let p = Policy::default();
        for name in ["fRoM", "sUBjeCt", "dAte"] {
            let single = signature("From:Subject:Date", "");
            let double = signature(&format!("From:Subject:Date:\t{name}"), "");
            let mut fields = vec![
                ("From", "one"),
                ("Subject", "two"),
                ("Date", "three"),
                (name, "four"),
                (SIG, &double),
            ];
            assert_eq!(check(p, &fields), Ok(ReadyForVerification));
            fields.push((SIG, &single));
            assert_eq!(check(p, &fields), Err(UnsignedHeader));
            fields.pop();
            fields.push((name, "five"));
            assert_eq!(check(p, &fields), Err(UnsignedHeader));
        }
        assert_eq!(
            check(p, &[FROM, (SIG, &signature("from:FROM", ""))]),
            Ok(ReadyForVerification)
        );
        for h in ["from::date", "from:", "from:bad name"] {
            assert!(check(p, &[FROM, (SIG, &signature(h, ""))]).is_err());
        }
    }

    #[test]
    fn charges_wire_copies_across_signatures_before_whitespace_or_escape_decoding() {
        let copy = "\tX:=41|Y:b ";
        let sig = signature("from", &format!("z={copy};"));
        let fields = [FROM, (SIG, sig.as_str()), (SIG, sig.as_str())];
        let exact = Policy {
            max_copied_bytes: 2 * copy.len(),
            ..Policy::default()
        };
        assert_eq!(check(exact, &fields), Ok(ReadyForVerification));
        for max_copied_bytes in [0, copy.len() - 1, exact.max_copied_bytes - 1] {
            assert_eq!(
                check(
                    Policy {
                        max_copied_bytes,
                        ..exact
                    },
                    &fields
                ),
                Err(CopiedHeaderLimit)
            );
        }
        assert_eq!(
            one("z=From:a=7Cb|Subject:=E4=B8=AD=09"),
            Ok(ReadyForVerification)
        );
        for copy in [
            "no-colon",
            ":a",
            "X:a|",
            "X:=",
            "X:=G1",
            "X:=0C",
            "X:=0D=0A",
            "X:=E2=80=AE",
            "X:=EF=B8=8F",
            "X:=E1=85=9F",
        ] {
            assert_eq!(one(&format!("z={copy}")), Err(InvalidCopy));
        }
        assert_eq!(
            one("z=X:a;z=Y:b"),
            Err(Signature(dkim::Denial::DuplicateTag))
        );
    }

    #[test]
    fn only_simple_and_relaxed_are_admitted_in_either_position() {
        for mode in [
            "",
            "c=simple",
            "c=relaxed",
            "c=relaxed/simple",
            "c=simple /\trelaxed",
            "c=relaxed/relaxed",
        ] {
            assert_eq!(one(mode), Ok(ReadyForVerification));
        }
        for bad in [
            "c=other",
            "c=/simple",
            "c=simple/",
            "c=simple/other",
            "c=relaxed/simple/simple",
        ] {
            assert_eq!(
                one(bad),
                Err(Signature(dkim::Denial::InvalidCanonicalization))
            );
        }
        assert_eq!(
            one("c=simple;c=relaxed"),
            Err(Signature(dkim::Denial::DuplicateTag))
        );
    }

    #[test]
    fn rejects_controls_before_trimming_but_allows_unfolded_tabs() {
        let p = Policy::default();
        let sig = signature("From\t: Subject", "");
        let message = |text: &str| check(p, &[FROM, ("Subject", text), (SIG, &sig)]);
        assert_eq!(message("\tRésumé\t中文"), Ok(ReadyForVerification));
        for c in (0u8..=0x9f)
            .map(char::from)
            .filter(|&c| c.is_control() && c != '\t')
            .chain([
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{180e}',
                '\u{200b}',
                '\u{2028}',
                '\u{202e}',
                '\u{2066}',
                '\u{3164}',
                '\u{fe00}',
                '\u{fe0f}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e0100}',
                '\u{e0fff}',
            ])
        {
            assert_eq!(message(&format!("x{c}")), Err(InvalidHeader));
            assert_eq!(one(&format!("ext={c}x")), Err(InvalidHeader));
        }
        for name in ["From ", "From:", "Dkim-Signature\t", "Fr\u{200b}om"] {
            assert_eq!(
                check(p, &[FROM, (name, "x"), (SIG, &sig)]),
                Err(InvalidHeader)
            );
        }
    }

    #[test]
    fn checks_time_order_skew_and_hard_expiration() {
        for extra in ["t=0", "t=1300", "x=1001", "t=999;x=1001"] {
            assert_eq!(one(extra), Ok(ReadyForVerification));
        }
        assert_eq!(one("t=1301"), Err(Signature(dkim::Denial::FutureSignature)));
        assert_eq!(one("x=1000"), Err(Signature(dkim::Denial::Expired)));
        for bad in [
            "t=+1",
            "x=-1",
            "t=1234567890123",
            "t=1001;x=1001",
            "t=1010;x=1009",
        ] {
            assert_eq!(one(bad), Err(Signature(dkim::Denial::InvalidTime)));
        }
    }

    #[test]
    fn invalid_inputs_cannot_poison_the_clock_or_revive_an_expired_signature() {
        let p = Policy::default();
        let mut guard = Guard::default();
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
                max_copied_bytes: MAX_COPIED_BYTES + 1,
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
            assert_eq!(guard.check(invalid, NOW + 1, &[], b""), Err(InvalidPolicy));
        }
        for now in [-1, i64::MAX] {
            assert_eq!(guard.check(p, now, &[], b""), Err(InvalidClock));
        }
        let no_skew = Policy {
            clock_skew_secs: 0,
            ..p
        };
        assert_eq!(guard.check(no_skew, i64::MAX, &[], b""), Err(InvalidClock));
        let sig = signature("from", "x=1000");
        let fields = [FROM, (SIG, sig.as_str())];
        assert_eq!(
            guard.check(p, NOW, &fields, b""),
            Err(Signature(dkim::Denial::Expired))
        );
        assert_eq!(guard.check(p, NOW - 1, &fields, b""), Err(ClockRegression));
        assert_eq!(
            guard.check(p, NOW, &fields, b""),
            Err(Signature(dkim::Denial::Expired))
        );
    }

    #[test]
    fn validates_signer_and_binary_tags_without_echoing_any_message_data() {
        let sig = signature("From", "z=Subject:private");
        let verify = |text: &str| check(Policy::default(), &[FROM, (SIG, text)]);
        assert_eq!(format!("{:?}", verify(&sig)), "Ok(ReadyForVerification)");
        for domain in ["0x7f.1", "127.1", "bad..test"] {
            let result = verify(&sig.replace("example.test", domain));
            assert_eq!(format!("{result:?}"), "Err(Signature(InvalidDomain))");
        }
        assert_eq!(
            verify(&sig.replace("s=private", "s=bad..name")),
            Err(Signature(dkim::Denial::InvalidSelector))
        );
        for (byte, len) in [(1, 32), (2, 64)] {
            let mut zero = STANDARD.encode(vec![0; len]);
            zero.insert(1, '\t');
            let value = sig.replace(&STANDARD.encode(vec![byte; len]), &zero);
            assert_eq!(verify(&value), Err(InvalidEncoding));
        }
        assert!(verify(&sig.replace("bh=", "bh=!!")).is_err());
        assert!(verify(&sig.replace("v=1;", "")).is_err());
        assert_eq!(
            verify(&sig.replace("v=1;", "extra=x; v=1;")),
            Err(InvalidHeader)
        );
        for bad in ["broken", "ext=1;;other=2", "ext=1; ;", "h=from"] {
            assert!(one(bad).is_err());
        }
    }
}
