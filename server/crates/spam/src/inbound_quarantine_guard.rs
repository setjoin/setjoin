//! Stage B preflight for one resolved inbound delivery. Supply the original
//! pre-rewrite bytes and trusted worker projections only. A denial stops the
//! operation. Clear never overrides other holds, rejection or delivery policy.
#![forbid(unsafe_code)]

use crate::auth_results_spoof_guard::{self as auth, AuthResultsSpoofGuard};
use setjoin_mime::{header_folding_abuse_guard::validate_headers, parse_address, unfold_headers};
use std::fmt;

/// Receiver-assigned identities. Never use the sender's Message-ID.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub mailbox_id: i64,
    pub message_id: i64,
    pub generation: u64,
}

/// Fresh worker authorization for this exact delivery and its tenant policy.
/// The host supplies None on lookup failure, revocation or inactive ownership.
pub struct Grant<'a> {
    pub binding: Binding,
    pub auth_results: &'a AuthResultsSpoofGuard<'a>,
}

#[derive(Clone, Copy)]
pub struct Message<'a> {
    pub binding: Binding,
    pub raw: &'a [u8],
}

impl fmt::Debug for Message<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Message(<redacted>)")
    }
}

/// Local verifier conclusion for the single From mailbox. Inbound headers
/// cannot establish verification. Missing or failed checks are Unknown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SenderVerdict {
    Verified,
    Spoofed,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScannerVerdict {
    Clean,
    Spam,
    Suspicious,
    Malicious,
    Unknown,
    Error,
}

impl ScannerVerdict {
    /// Exact local adapter tokens only. Never trim, decode lossily or accept
    /// a prefix. Transport, timeout and protocol failures must use Error.
    pub fn from_token(token: &[u8]) -> Self {
        match token {
            b"clean" => Self::Clean,
            b"spam" => Self::Spam,
            b"suspicious" => Self::Suspicious,
            b"malicious" => Self::Malicious,
            b"error" => Self::Error,
            _ => Self::Unknown,
        }
    }
}

/// Bind both results to the original input seen by the local verifiers.
/// Clean requires successful completion of every required scan.
#[derive(Debug)]
pub struct Evidence<'a> {
    pub message: Message<'a>,
    pub sender: SenderVerdict,
    pub scanner: ScannerVerdict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    EvidenceMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuarantineReason {
    ScannerSpam,
    ScannerSuspicious,
    ScannerMalicious,
    ScannerUnknown,
    ScannerError,
    SenderSpoofed,
    SenderUnknown,
    InvalidHeaders,
    InvalidFrom,
    ForgedAuthResults,
    InvalidAuthResults,
}

impl QuarantineReason {
    /// Stable audit codes. Never include scanner diagnostics or message text.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ScannerSpam => "scanner_spam",
            Self::ScannerSuspicious => "scanner_suspicious",
            Self::ScannerMalicious => "scanner_malicious",
            Self::ScannerUnknown => "scanner_unknown",
            Self::ScannerError => "scanner_error",
            Self::SenderSpoofed => "sender_spoofed",
            Self::SenderUnknown => "sender_unknown",
            Self::InvalidHeaders => "invalid_headers",
            Self::InvalidFrom => "invalid_from",
            Self::ForgedAuthResults => "forged_auth_results",
            Self::InvalidAuthResults => "invalid_auth_results",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Clear,
    Quarantine(QuarantineReason),
}

#[must_use = "enforce quarantine before delivery"]
#[derive(Debug)]
pub struct Verdict<'a> {
    message: Message<'a>,
    disposition: Disposition,
}

impl<'a> Verdict<'a> {
    /// Forensic storage only. Filter untrusted fields on a separate delivery copy.
    pub fn original(&self) -> Message<'a> {
        self.message
    }

    pub fn disposition(&self) -> Disposition {
        self.disposition
    }
}

/// Authorize before inspecting evidence or message contents. A missing report
/// is an unknown scan. A report for another input cannot classify this one.
pub fn classify<'a>(
    message: Message<'a>,
    grant: Option<Grant<'_>>,
    evidence: Option<Evidence<'_>>,
) -> Result<Verdict<'a>, Denial> {
    let grant = grant.ok_or(Denial::Forbidden)?;
    let binding = message.binding;
    if binding.tenant_id <= 0
        || binding.owner_id <= 0
        || binding.mailbox_id <= 0
        || binding.message_id <= 0
        || binding.generation == 0
        || grant.binding != binding
    {
        return Err(Denial::Forbidden);
    }

    let disposition = match evidence {
        None => Disposition::Quarantine(QuarantineReason::ScannerUnknown),
        Some(report) => {
            let scanned = report.message.raw;
            if report.message.binding != binding
                || (!std::ptr::eq(scanned, message.raw) && scanned != message.raw)
            {
                return Err(Denial::EvidenceMismatch);
            }
            match check(&report, grant.auth_results) {
                Ok(()) => Disposition::Clear,
                Err(reason) => Disposition::Quarantine(reason),
            }
        }
    };
    Ok(Verdict {
        message,
        disposition,
    })
}

// Preserve the scanner's primary reason even when the sender also fails.
fn check(report: &Evidence<'_>, guard: &AuthResultsSpoofGuard<'_>) -> Result<(), QuarantineReason> {
    use QuarantineReason::*;

    match report.scanner {
        ScannerVerdict::Clean => {}
        ScannerVerdict::Spam => return Err(ScannerSpam),
        ScannerVerdict::Suspicious => return Err(ScannerSuspicious),
        ScannerVerdict::Malicious => return Err(ScannerMalicious),
        ScannerVerdict::Unknown => return Err(ScannerUnknown),
        ScannerVerdict::Error => return Err(ScannerError),
    }
    match report.sender {
        SenderVerdict::Verified => {}
        SenderVerdict::Spoofed => return Err(SenderSpoofed),
        SenderVerdict::Unknown => return Err(SenderUnknown),
    }

    // Validation bounds the separator search. Only unfold a header copy.
    let raw = report.message.raw;
    validate_headers(raw).map_err(|_| InvalidHeaders)?;
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(InvalidHeaders)?;
    let unfolded = unfold_headers(&raw[..end]);
    let headers = std::str::from_utf8(&unfolded).map_err(|_| InvalidHeaders)?;
    let mut claims = Vec::new();
    let mut from = None;
    for field in headers.lines() {
        let (name, value) = field.split_once(':').ok_or(InvalidHeaders)?;
        if name.eq_ignore_ascii_case("From") {
            // validate_headers already rejected duplicate singletons.
            from = Some(value);
        } else if name.eq_ignore_ascii_case("Authentication-Results") {
            claims.push(value);
        }
    }
    parse_address(from.ok_or(InvalidFrom)?.as_bytes()).map_err(|_| InvalidFrom)?;
    guard
        .evaluate(auth::Headers {
            before_ingress: &claims,
            local: &[],
        })
        .map(|_| ())
        .map_err(|denial| match denial {
            auth::Denial::BoundaryMismatch | auth::Denial::ExternalPass => ForgedAuthResults,
            _ => InvalidAuthResults,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Disposition::{Clear, Quarantine};
    use QuarantineReason::*;
    use ScannerVerdict::{Clean, Error, Malicious, Spam, Suspicious, Unknown};
    use SenderVerdict::{Spoofed, Verified};

    const BINDING: Binding = Binding {
        tenant_id: 11,
        owner_id: 22,
        mailbox_id: 33,
        message_id: 44,
        generation: 55,
    };
    const RAW: &[u8] = b"From: sender@example.test\r\nSubject: private\r\n\tfolded \t\r\n\
        X-Spam-Status: No\r\n\r\n\xff\0\nAuthentication-Results: mx.test; spf=pass\r\n.";

    fn evaluate<'a>(
        message: Message<'a>,
        live: Option<Binding>,
        report: Option<Evidence<'_>>,
    ) -> Result<Verdict<'a>, Denial> {
        let guard = AuthResultsSpoofGuard::new(
            auth::Policy {
                max_headers: 2,
                max_header_bytes: 1024,
                max_total_bytes: 2048,
                max_methods: 4,
                max_comment_depth: 2,
            },
            &["mx.test"],
        )
        .unwrap();
        let grant = live.map(|binding| Grant {
            binding,
            auth_results: &guard,
        });
        classify(message, grant, report)
    }

    fn report(message: Message<'_>) -> Evidence<'_> {
        Evidence {
            message,
            sender: Verified,
            scanner: Clean,
        }
    }

    fn assert_verdict(
        raw: &[u8],
        sender: SenderVerdict,
        scanner: ScannerVerdict,
        expected: Disposition,
    ) {
        let snapshot = raw.to_vec();
        let message = Message {
            binding: BINDING,
            raw,
        };
        let evidence = Evidence {
            message,
            sender,
            scanner,
        };
        let verdict = evaluate(message, Some(BINDING), Some(evidence)).unwrap();
        assert_eq!(verdict.disposition(), expected);
        assert!(verdict.original().binding == BINDING);
        assert!(std::ptr::eq(verdict.original().raw, raw));
        assert_eq!(verdict.original().raw, snapshot.as_slice());
    }

    #[test]
    fn only_an_explicit_clean_scan_and_verified_sender_can_clear() {
        for (token, scanner, reason, code) in [
            ("spam", Spam, ScannerSpam, "scanner_spam"),
            (
                "suspicious",
                Suspicious,
                ScannerSuspicious,
                "scanner_suspicious",
            ),
            (
                "malicious",
                Malicious,
                ScannerMalicious,
                "scanner_malicious",
            ),
            ("unknown", Unknown, ScannerUnknown, "scanner_unknown"),
            ("error", Error, ScannerError, "scanner_error"),
        ] {
            assert_eq!(ScannerVerdict::from_token(token.as_bytes()), scanner);
            assert_eq!(reason.code(), code);
            for sender in [Verified, Spoofed, SenderVerdict::Unknown] {
                assert_verdict(RAW, sender, scanner, Quarantine(reason));
            }
        }
        assert_eq!(ScannerVerdict::from_token(b"clean"), Clean);
        assert_verdict(RAW, Verified, Clean, Clear);
        assert_verdict(RAW, Spoofed, Clean, Quarantine(SenderSpoofed));
        assert_verdict(
            RAW,
            SenderVerdict::Unknown,
            Clean,
            Quarantine(SenderUnknown),
        );
        assert_eq!(SenderSpoofed.code(), "sender_spoofed");
        assert_eq!(SenderUnknown.code(), "sender_unknown");
    }

    #[test]
    fn absent_malformed_and_future_verdicts_are_never_clean() {
        let message = Message {
            binding: BINDING,
            raw: RAW,
        };
        let absent = evaluate(message, Some(BINDING), None).unwrap();
        assert_eq!(absent.disposition(), Quarantine(ScannerUnknown));
        assert!(std::ptr::eq(absent.original().raw, message.raw));

        for token in [
            b"".as_slice(),
            b"new_result",
            b"ok",
            b"CLEAN",
            b" clean",
            b"clean ",
            b"clean\0",
            b"clean\r\nmalicious",
            b"cle\xffan",
        ] {
            let scanner = ScannerVerdict::from_token(token);
            assert_eq!(scanner, Unknown);
            assert_verdict(RAW, Verified, scanner, Quarantine(ScannerUnknown));
        }
    }

    #[test]
    fn every_pre_ingress_claim_is_untrusted_including_later_folds() {
        for (claims, reason) in [
            ("Authentication-Results: MX.test; none", ForgedAuthResults),
            (
                "Authentication-Results: relay.test; spf=fail\r\n\
                 aUtHeNtIcAtIoN-ReSuLtS: other.test;\r\n\tDkim=PaSs",
                ForgedAuthResults,
            ),
            ("Authentication-Results: broken", InvalidAuthResults),
            (
                "Authentication-Results: a.test; none\r\n\
                 Authentication-Results: A.test; none",
                InvalidAuthResults,
            ),
            (
                "Authentication-Results: a.test; none\r\n\
                 Authentication-Results: b.test; none\r\n\
                 Authentication-Results: c.test; none",
                InvalidAuthResults,
            ),
        ] {
            let raw = format!("From: sender@example.test\r\n{claims}\r\n\r\nbody");
            assert_verdict(raw.as_bytes(), Verified, Clean, Quarantine(reason));
        }
        let raw = b"From: sender@example.test\r\nAuthentication-Results: a.test; none\r\n\
            Authentication-Results: b.test; spf=fail\r\n\r\n";
        assert_verdict(raw, Verified, Clean, Clear);
        assert_eq!(ForgedAuthResults.code(), "forged_auth_results");
        assert_eq!(InvalidAuthResults.code(), "invalid_auth_results");
    }

    #[test]
    fn authentication_reasons_require_quoting_for_mime_specials() {
        for (reason, expected) in [
            ("<bad>", Quarantine(InvalidAuthResults)),
            ("bad@relay.test", Quarantine(InvalidAuthResults)),
            ("\"<bad>\"", Clear),
            ("bad-signature", Clear),
        ] {
            let raw = format!(
                "From: sender@example.test\r\nAuthentication-Results: relay.test; \
                 spf=fail reason={reason} smtp.mailfrom=sender@example.test\r\n\r\n"
            );
            assert_verdict(raw.as_bytes(), Verified, Clean, expected);
        }
    }

    #[test]
    fn malformed_authentication_properties_cannot_clear_quarantine() {
        for (value, expected) in [
            ("<bad>", Quarantine(InvalidAuthResults)),
            ("sender@@example.test", Quarantine(InvalidAuthResults)),
            ("sender@", Quarantine(InvalidAuthResults)),
            ("a..b@example.test", Quarantine(InvalidAuthResults)),
            ("\"<bad>\"", Clear),
            ("example.test", Clear),
            ("@example.test", Clear),
            ("first.last+tag@example.test", Clear),
        ] {
            let raw = format!(
                "From: sender@example.test\r\nAuthentication-Results: relay.test; \
                 spf=fail reason=denied smtp.mailfrom={value}\r\n\r\n"
            );
            assert_verdict(raw.as_bytes(), Verified, Clean, expected);
        }
    }

    #[test]
    fn malformed_or_ambiguous_headers_are_held_verbatim() {
        for raw in [
            b"".as_slice(),
            b"From: a@example.test\n\nbody",
            b"From: a@example.test\r\n",
            b"From: a@example.test\r\nFrOm: b@example.test\r\n\r\n",
            b"Subject: a\r\n From: b@example.test\r\n\r\n",
            b"From: a@example.test\r\nSubject: \xff\r\n\r\n",
        ] {
            assert_verdict(raw, Verified, Clean, Quarantine(InvalidHeaders));
        }
        for raw in [
            b"Subject: no author\r\n\r\nFrom: a@example.test".as_slice(),
            b"From:\r\n\r\n",
            b"From: a@example.test, b@example.test\r\n\r\n",
        ] {
            assert_verdict(raw, Verified, Clean, Quarantine(InvalidFrom));
        }
        assert_eq!(InvalidHeaders.code(), "invalid_headers");
        assert_eq!(InvalidFrom.code(), "invalid_from");
    }

    fn bindings(id: i64, generation: u64) -> [Binding; 5] {
        [
            Binding {
                tenant_id: id,
                ..BINDING
            },
            Binding {
                owner_id: id,
                ..BINDING
            },
            Binding {
                mailbox_id: id,
                ..BINDING
            },
            Binding {
                message_id: id,
                ..BINDING
            },
            Binding {
                generation,
                ..BINDING
            },
        ]
    }

    #[test]
    fn even_matching_nonpositive_identities_are_forbidden() {
        for id in [i64::MIN, -1, 0] {
            for binding in bindings(id, 0) {
                let message = Message { binding, raw: RAW };
                assert_eq!(
                    evaluate(message, Some(binding), Some(report(message))).err(),
                    Some(Denial::Forbidden)
                );
            }
        }
        for (id, generation) in [(1, 1), (i64::MAX, u64::MAX)] {
            for binding in bindings(id, generation) {
                let message = Message { binding, raw: RAW };
                let verdict = evaluate(message, Some(binding), Some(report(message))).unwrap();
                assert_eq!(verdict.disposition(), Clear);
            }
        }
    }

    #[test]
    fn authorization_precedes_report_validation_and_never_crosses_scope() {
        let message = Message {
            binding: BINDING,
            raw: RAW,
        };
        assert_eq!(evaluate(message, None, None).err(), Some(Denial::Forbidden));
        for binding in bindings(99, 54) {
            let other = Message { binding, ..message };
            assert_eq!(
                evaluate(message, Some(binding), Some(report(other))).err(),
                Some(Denial::Forbidden)
            );
            assert_eq!(
                evaluate(message, Some(BINDING), Some(report(other))).err(),
                Some(Denial::EvidenceMismatch)
            );
        }
    }

    #[test]
    fn evidence_must_cover_every_octet_and_verdict_keeps_the_original_allocation() {
        let message = Message {
            binding: BINDING,
            raw: RAW,
        };
        let mut copy = RAW.to_vec();
        let same = Message {
            raw: &copy,
            ..message
        };
        let verdict = evaluate(message, Some(BINDING), Some(report(same))).unwrap();
        assert_eq!(verdict.disposition(), Clear);
        assert!(std::ptr::eq(verdict.original().raw, message.raw));

        copy.pop();
        for raw in [&copy[..], b"".as_slice()] {
            let changed = Message { raw, ..message };
            assert_eq!(
                evaluate(message, Some(BINDING), Some(report(changed))).err(),
                Some(Denial::EvidenceMismatch)
            );
        }
        copy.push(b'!');
        let changed = Message {
            raw: &copy,
            ..message
        };
        assert_eq!(
            evaluate(message, Some(BINDING), Some(report(changed))).err(),
            Some(Denial::EvidenceMismatch)
        );
    }

    #[test]
    fn debug_omits_raw_and_delivery_identifiers() {
        let message = Message {
            binding: BINDING,
            raw: RAW,
        };
        let evidence = report(message);
        let diagnostics = format!("{message:?} {evidence:?}");
        let verdict = evaluate(message, Some(BINDING), Some(evidence)).unwrap();
        let diagnostics = format!("{diagnostics} {verdict:#?}");
        assert!(diagnostics.contains("<redacted>"));
        for sensitive in [
            "sender@",
            "private",
            "example.test",
            "11",
            "22",
            "33",
            "44",
            "55",
        ] {
            assert!(!diagnostics.contains(sensitive));
        }
    }
}
