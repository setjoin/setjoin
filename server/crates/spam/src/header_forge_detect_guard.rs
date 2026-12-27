//! Strip untrusted assertions before local scoring. Supply the complete external
//! header list in wire order, preserving duplicates. Validate wire framing with
//! `setjoin_mime::header_folding_abuse_guard::validate_headers` before unfolding.
//! Verify signatures against the original bytes. Add local results only after
//! filtering. No peer name, authserv-id or header value can grant trust here.
//! On denial, stop processing the message. Never fall back to the input list.
#![forbid(unsafe_code)]

use setjoin_mime::header_folding_abuse_guard::{validate_unfolded_value, MAX_LINE_BYTES};
pub use setjoin_mime::header_folding_abuse_guard::{MAX_FIELDS, MAX_FIELD_BYTES, MAX_HEADER_BYTES};
use std::fmt;

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub max_fields: usize,
    /// Inclusive budget for unfolded fields, including ": " and CRLF per field.
    pub max_header_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    EmptyBlock,
    TooManyFields,
    HeadersTooLarge,
    FieldTooLarge,
    InvalidName,
    InvalidValue,
    DuplicateSingleton,
    Allocation,
}

/// Counts only. Repeated assertions are stripped individually.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Stripped {
    pub authentication_results: usize,
    pub arc: usize,
    pub received_spf: usize,
    pub x_setjoin: usize,
    pub x_spam: usize,
}

impl Stripped {
    fn counter(&mut self, name: &str) -> Option<&mut usize> {
        let starts = |prefix: &str| {
            name.get(..prefix.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
        };
        if name.eq_ignore_ascii_case("Authentication-Results") {
            Some(&mut self.authentication_results)
        } else if starts("ARC-") {
            Some(&mut self.arc)
        } else if name.eq_ignore_ascii_case("Received-SPF") {
            Some(&mut self.received_spf)
        } else if starts("X-Setjoin-") {
            Some(&mut self.x_setjoin)
        } else if starts("X-Spam-") {
            Some(&mut self.x_spam)
        } else {
            None
        }
    }
}

#[must_use = "only use the filtered fields for downstream processing"]
pub struct SanitizedHeaders<'a> {
    fields: Vec<(&'a str, &'a str)>,
    pub stripped: Stripped,
}

impl<'a> SanitizedHeaders<'a> {
    /// Original spelling, values and order. Message data must stay out of logs.
    pub fn fields(&self) -> &[(&'a str, &'a str)] {
        &self.fields
    }
}

impl fmt::Debug for SanitizedHeaders<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SanitizedHeaders")
            .field("kept", &self.fields.len())
            .field("stripped", &self.stripped)
            .finish()
    }
}

// Match MIME's singleton set and protect the envelope return path and part
// metadata. Received, DKIM signatures and separate resent blocks may repeat.
const SINGLETONS: &[&str] = &[
    "From",
    "Sender",
    "Reply-To",
    "To",
    "Cc",
    "Bcc",
    "Subject",
    "Date",
    "Message-ID",
    "In-Reply-To",
    "References",
    "MIME-Version",
    "Content-Type",
    "Content-Transfer-Encoding",
    "Content-Disposition",
    "Content-ID",
    "Return-Path",
];

pub struct HeaderForgeDetectGuard {
    policy: Policy,
}

impl HeaderForgeDetectGuard {
    pub fn new(policy: Policy) -> Result<Self, Denial> {
        if !(1..=MAX_FIELDS).contains(&policy.max_fields)
            || !("X: \r\n".len()..=MAX_HEADER_BYTES).contains(&policy.max_header_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self { policy })
    }

    /// Validate every unfolded field, including discarded ones. Duplicate
    /// singletons are ambiguous even when their bytes happen to agree.
    pub fn sanitize_external<'a>(
        &self,
        headers: &[(&'a str, &'a str)],
    ) -> Result<SanitizedHeaders<'a>, Denial> {
        if headers.is_empty() {
            return Err(Denial::EmptyBlock);
        }
        if headers.len() > self.policy.max_fields {
            return Err(Denial::TooManyFields);
        }
        let mut remaining = self.policy.max_header_bytes;
        let mut seen = [false; SINGLETONS.len()];
        let mut stripped = Stripped::default();
        let mut fields = Vec::new();
        fields
            .try_reserve_exact(headers.len())
            .map_err(|_| Denial::Allocation)?;
        for &(name, value) in headers {
            let bytes = name
                .len()
                .checked_add(value.len())
                .and_then(|n| n.checked_add(": \r\n".len()))
                .filter(|&n| n <= MAX_FIELD_BYTES)
                .ok_or(Denial::FieldTooLarge)?;
            remaining = remaining
                .checked_sub(bytes)
                .ok_or(Denial::HeadersTooLarge)?;
            // RFC 5322 ftext, leaving space for the colon on the first line.
            if name.is_empty()
                || name.len() >= MAX_LINE_BYTES
                || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
            {
                return Err(Denial::InvalidName);
            }
            validate_unfolded_value(value).map_err(|_| Denial::InvalidValue)?;
            if let Some(count) = stripped.counter(name) {
                *count = count.checked_add(1).ok_or(Denial::TooManyFields)?;
                continue;
            }
            for (singleton, flag) in SINGLETONS.iter().zip(&mut seen) {
                if name.eq_ignore_ascii_case(singleton) && std::mem::replace(flag, true) {
                    return Err(Denial::DuplicateSingleton);
                }
            }
            fields.push((name, value));
        }
        Ok(SanitizedHeaders { fields, stripped })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        max_fields: MAX_FIELDS,
        max_header_bytes: MAX_HEADER_BYTES,
    };

    #[test]
    fn strips_every_external_claim_including_duplicates_and_unknown_suffixes() -> Result<(), Denial>
    {
        let guard = HeaderForgeDetectGuard::new(POLICY)?;
        let result = guard.sanitize_external(&[
            ("Received", "first"),
            ("aUthentication-RESULTS", "local.invalid; dkim=pass"),
            ("ARC-Seal", "i=1"),
            ("Arc-Authentication-Results", "i=1; local.invalid; spf=pass"),
            ("arc-message-signature", "i=1"),
            ("ARC-Future", ""),
            ("X-SetJOIN-Internal", "yes"),
            ("X-SPAM-Status", "No"),
            ("Subject", "\tCafé\t東京 "),
            ("x-Spam-STATUS", "Yes"),
            ("Received-SPF", "pass"),
            ("Received", "second"),
            ("Authentication-Results", "other.invalid; none"),
            ("received-spf", "fail"),
            ("x-spam-", ""),
            ("X-Setjoin-", ""),
        ])?;
        assert_eq!(
            result.fields(),
            &[
                ("Received", "first"),
                ("Subject", "\tCafé\t東京 "),
                ("Received", "second"),
            ]
        );
        assert_eq!(
            result.stripped,
            Stripped {
                authentication_results: 2,
                arc: 4,
                received_spf: 2,
                x_setjoin: 2,
                x_spam: 3,
            }
        );
        let again = guard.sanitize_external(result.fields())?;
        assert_eq!(again.fields(), result.fields());
        assert_eq!(again.stripped, Stripped::default());
        Ok(())
    }

    #[test]
    fn matches_names_only_and_preserves_repeatable_fields() -> Result<(), Denial> {
        let guard = HeaderForgeDetectGuard::new(POLICY)?;
        let fields = [
            ("Authentication-Results-Note", "X-Spam-Status: Yes"),
            ("Received-SPF2", ""),
            ("Archive", "ARC-Seal"),
            ("X-SetjoinX", ""),
            ("X-Spammer", ""),
            ("DKIM-Signature", "a"),
            ("DKIM-Signature", "b"),
            ("Resent-From", "a"),
            ("Resent-From", "b"),
        ];
        let result = guard.sanitize_external(&fields)?;
        assert_eq!(result.fields(), fields);
        assert_eq!(result.stripped, Stripped::default());
        Ok(())
    }

    #[test]
    fn rejects_equal_and_conflicting_singletons_across_stripped_fields() -> Result<(), Denial> {
        let guard = HeaderForgeDetectGuard::new(POLICY)?;
        for name in [
            "From",
            "Sender",
            "Reply-To",
            "To",
            "Cc",
            "Bcc",
            "Date",
            "Message-ID",
            "In-Reply-To",
            "References",
            "Subject",
            "Return-Path",
            "MIME-Version",
            "Content-Type",
            "Content-Transfer-Encoding",
            "Content-Disposition",
            "Content-ID",
        ] {
            let duplicate = name.to_ascii_uppercase();
            for other in ["first", "second"] {
                let result = guard.sanitize_external(&[
                    (name, "first"),
                    ("X-Spam-Status", "No"),
                    (&duplicate, other),
                ]);
                assert_eq!(result.err(), Some(Denial::DuplicateSingleton));
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_malformed_names_and_folding_even_on_discarded_fields() -> Result<(), Denial> {
        let guard = HeaderForgeDetectGuard::new(POLICY)?;
        for name in [
            "",
            " From",
            "\tX-Spam-Status",
            "Received-SPF ",
            "X-Spam-:",
            "X-\tSpam",
            "ARC-\r\nFrom",
            "X-Setjoin-\u{200b}",
            "Fróm",
            &"x".repeat(MAX_LINE_BYTES),
        ] {
            assert_eq!(
                guard.sanitize_external(&[(name, "")]).err(),
                Some(Denial::InvalidName)
            );
        }
        for value in [
            "a\r\nFrom: hidden",
            "a\nX-Spam-Status: No",
            "a\rBcc: hidden",
            "a\r\n From: hidden",
            "a\r\n\tfold",
            "\r\n\r\nbody",
        ] {
            for name in [
                "Subject",
                "Authentication-Results",
                "ARC-Seal",
                "X-Spam-Status",
            ] {
                let result = guard.sanitize_external(&[("From", "first"), (name, value)]);
                assert_eq!(result.err(), Some(Denial::InvalidValue));
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_controls_and_invisible_characters_in_unfolded_values() -> Result<(), Denial> {
        let guard = HeaderForgeDetectGuard::new(POLICY)?;
        let controls = ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}');
        for c in controls.filter(|&c| c != '\t').chain([
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0fff}',
        ]) {
            let value = format!("a{c}b");
            for name in ["Subject", "Received-SPF", "X-Setjoin-Internal"] {
                assert_eq!(
                    guard.sanitize_external(&[(name, &value)]).err(),
                    Some(Denial::InvalidValue)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_policy_is_never_clamped() {
        for max_fields in [0, MAX_FIELDS + 1, usize::MAX] {
            assert!(matches!(
                HeaderForgeDetectGuard::new(Policy {
                    max_fields,
                    ..POLICY
                }),
                Err(Denial::InvalidPolicy)
            ));
        }
        for max_header_bytes in [0, 4, MAX_HEADER_BYTES + 1, usize::MAX] {
            assert!(matches!(
                HeaderForgeDetectGuard::new(Policy {
                    max_header_bytes,
                    ..POLICY
                }),
                Err(Denial::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn charges_all_input_before_stripping_and_counts_utf8_octets() -> Result<(), Denial> {
        let guard = HeaderForgeDetectGuard::new(Policy {
            max_fields: 2,
            max_header_bytes: "X: é\r\nARC-: \r\n".len(),
        })?;
        assert_eq!(guard.sanitize_external(&[]).err(), Some(Denial::EmptyBlock));
        assert_eq!(
            guard
                .sanitize_external(&[("X", "é"), ("ARC-", "")])?
                .fields(),
            &[("X", "é")]
        );
        assert_eq!(
            guard.sanitize_external(&[("X", "é"), ("ARC-", "a")]).err(),
            Some(Denial::HeadersTooLarge)
        );
        assert_eq!(
            guard.sanitize_external(&[("X", ""); 3]).err(),
            Some(Denial::TooManyFields)
        );
        Ok(())
    }

    #[test]
    fn hard_limits_are_inclusive_and_never_truncate() -> Result<(), Denial> {
        let guard = HeaderForgeDetectGuard::new(POLICY)?;
        let full = guard.sanitize_external(&[("X-Spam-Status", "No"); MAX_FIELDS])?;
        assert_eq!(full.stripped.x_spam, MAX_FIELDS);
        assert!(full.fields().is_empty());
        assert_eq!(
            guard
                .sanitize_external(&[("X-Spam-Status", "No"); MAX_FIELDS + 1])
                .err(),
            Some(Denial::TooManyFields)
        );
        let value = "a".repeat(MAX_FIELD_BYTES - "ARC-: \r\n".len());
        let mut headers = vec![("ARC-", value.as_str()); MAX_HEADER_BYTES / MAX_FIELD_BYTES];
        assert_eq!(
            guard.sanitize_external(&headers)?.stripped.arc,
            headers.len()
        );
        headers.push(("X", ""));
        assert_eq!(
            guard.sanitize_external(&headers).err(),
            Some(Denial::HeadersTooLarge)
        );
        assert_eq!(
            guard.sanitize_external(&[("ARC-X", &value)]).err(),
            Some(Denial::FieldTooLarge)
        );
        Ok(())
    }

    #[test]
    fn diagnostics_never_include_kept_or_discarded_message_data() -> Result<(), Denial> {
        let guard = HeaderForgeDetectGuard::new(POLICY)?;
        let fields = [
            ("X-private-marker", "sender@example.invalid"),
            ("X-Spam-Status", "192.0.2.1"),
        ];
        let result = guard.sanitize_external(&fields)?;
        for marker in ["private-marker", "example.invalid", "192.0.2.1", "sender"] {
            assert!(!format!("{result:?}").contains(marker));
        }
        let denied = guard.sanitize_external(&[("X-Spam-Status", "192.0.2.1\r\n")]);
        assert_eq!(format!("{denied:?}"), "Err(InvalidValue)");
        Ok(())
    }
}
