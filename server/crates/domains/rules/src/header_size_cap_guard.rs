//! Preflight expanded transport header edits before applying them. Share one
//! budget across all rules for a message. The caller still owns authorization,
//! namespace grants, final message size checks and signing.
#![forbid(unsafe_code)]

pub use crate::header_mod_allowlist::{
    HeaderModification, MAX_ACTIONS, MAX_LINE_BYTES, MAX_NAME_BYTES,
};

/// Gross bytes written across all rules, including each terminating CRLF.
pub const MAX_ADDED_BYTES: usize = 16 * 1024;

/// No field names, values or partial results in diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TooManyActions,
    InvalidName,
    ForbiddenHeader,
    InvalidValue,
    LineTooLong,
    AddedBytesExceeded,
}

/// Per-message accounting. No message content is retained.
#[derive(Default)]
pub struct HeaderBudget {
    added_bytes: usize,
}

impl HeaderBudget {
    pub fn added_bytes(&self) -> usize {
        self.added_bytes
    }

    /// Admit one rule atomically. Set and Append each write a complete field,
    /// even for repeated names. Remove validates the target without giving
    /// credit for deleted bytes. A failed batch consumes no budget.
    pub fn admit(&mut self, edits: &[HeaderModification<'_>]) -> Result<(), Error> {
        if edits.len() > MAX_ACTIONS {
            return Err(Error::TooManyActions);
        }
        let mut total = self.added_bytes;
        for &edit in edits {
            let (name, value) = match edit {
                HeaderModification::Set { name, value }
                | HeaderModification::Append { name, value } => (name, Some(value)),
                HeaderModification::Remove { name } => (name, None),
            };
            check_name(name)?;
            if let Some(value) = value {
                let bytes = line_bytes(name, value)?;
                total = total
                    .checked_add(bytes)
                    .and_then(|n| n.checked_add(2)) // CRLF
                    .filter(|&n| n <= MAX_ADDED_BYTES)
                    .ok_or(Error::AddedBytesExceeded)?;
            }
        }
        self.added_bytes = total;
        Ok(())
    }
}

fn check_name(name: &str) -> Result<(), Error> {
    // RFC 5322 section 3.6.8, field-name = 1*ftext. Never trim a target.
    if name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
    {
        return Err(Error::InvalidName);
    }

    // Keep the protections of HeaderPolicy and header_stamp_guard even
    // when a rule has been granted a broad namespace.
    const FORBIDDEN: &[&str] = &[
        "Received",
        "Received-SPF",
        "Authentication-Results",
        "Original-Authentication-Results",
        "X-Authentication-Results",
        "X-Original-Authentication-Results",
        "DKIM-Signature",
        "DomainKey-Signature",
        "Return-Path",
        "Delivered-To",
        "X-Original-To",
        "X-Received",
        "From",
        "Sender",
        "Reply-To",
        "To",
        "Cc",
        "Bcc",
        "Date",
        "Message-ID",
        "MIME-Version",
        "X-MS-Journal-Report",
        "Auto-Submitted",
        "X-Auto-Response-Suppress",
        "X-Loop",
        "Precedence",
        "BIMI-Location",
        "BIMI-Indicator",
        "TLS-Required",
        "X-Forefront-Antispam-Report",
        "X-Microsoft-Antispam",
        "X-AntiPhish",
        "Errors-To",
        "Return-Receipt-To",
        "Disposition-Notification-To",
        "Subject",
        "In-Reply-To",
        "References",
    ];
    const RESERVED_PREFIXES: &[&str] = &[
        "ARC-",
        "Resent-",
        "Content-",
        "X-Envelope-",
        "X-MS-Exchange-",
        "X-Setjoin-",
    ];
    if FORBIDDEN.iter().any(|key| name.eq_ignore_ascii_case(key))
        || RESERVED_PREFIXES.iter().any(|prefix| {
            name.get(..prefix.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
        })
    {
        return Err(Error::ForbiddenHeader);
    }
    Ok(())
}

fn line_bytes(name: &str, value: &str) -> Result<usize, Error> {
    // Bound the UTF-8 scan first. The RFC line limit includes ": " but
    // excludes the terminating CRLF charged to the message budget.
    let bytes = name
        .len()
        .checked_add(2)
        .and_then(|n| n.checked_add(value.len()))
        .filter(|&n| n <= MAX_LINE_BYTES)
        .ok_or(Error::LineTooLong)?;
    if value.trim().is_empty()
        || value.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        })
    {
        return Err(Error::InvalidValue);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use HeaderModification::{Append, Remove, Set};

    fn writes<'a>(name: &'a str, value: &'a str) -> [HeaderModification<'a>; 2] {
        [Set { name, value }, Append { name, value }]
    }

    #[test]
    fn protected_targets_are_case_insensitive_for_every_edit() {
        for name in [
            "rEcEiVeD",
            "AUTHENTICATION-results",
            "dKiM-Signature",
            "ARC-Seal",
            "arc-message-signature",
            "ArC-Authentication-Results",
            "arC-future",
            "ARC-",
            "Return-PATH",
            "fRoM",
            "Received-SPF",
            "Delivered-To",
            "Resent-From",
            "X-Envelope-To",
            "x-MS-eXchange-Trace",
            "X-Setjoin-Trace",
            "Bcc",
            "x-ms-journal-report",
            "AUTO-Submitted",
            "x-auto-response-suppress",
            "X-LOOP",
            "precedence",
            "bimi-location",
            "bimi-indicator",
            "tls-required",
            "x-forefront-antispam-report",
            "x-microsoft-antispam",
            "x-antiphish",
            "errors-to",
            "return-receipt-to",
            "disposition-notification-to",
            "subject",
            "in-reply-to",
            "references",
        ] {
            for edit in writes(name, "ok").into_iter().chain([Remove { name }]) {
                let mut budget = HeaderBudget::default();
                assert_eq!(budget.admit(&[edit]), Err(Error::ForbiddenHeader));
                assert_eq!(budget.added_bytes(), 0);
            }
        }
        for name in ["Arcade", "X-From", "Received-By", "X-Loopback"] {
            assert_eq!(HeaderBudget::default().admit(&writes(name, "ok")), Ok(()));
        }
    }

    #[test]
    fn names_require_rfc_5322_ftext_without_normalization() {
        for byte in 0..=127u8 {
            let name = format!("X{}Z", char::from(byte));
            let expected = match byte {
                33..=57 | 59..=126 => Ok(()),
                _ => Err(Error::InvalidName),
            };
            assert_eq!(
                HeaderBudget::default().admit(&writes(&name, "ok")),
                expected
            );
        }
        let max = "A".repeat(MAX_NAME_BYTES);
        assert_eq!(HeaderBudget::default().admit(&writes(&max, "ok")), Ok(()));
        for name in [
            "",
            " From",
            "From ",
            "X-é",
            "X-\u{202e}",
            &format!("{max}Z"),
        ] {
            for edit in writes(name, "ok").into_iter().chain([Remove { name }]) {
                assert_eq!(
                    HeaderBudget::default().admit(&[edit]),
                    Err(Error::InvalidName)
                );
            }
        }
    }

    #[test]
    fn single_line_values_reject_folding_controls_and_bidi_without_echoing_input() {
        for value in [
            "",
            "   ",
            "a\rb",
            "a\nb",
            "a\r\nBcc: b",
            "a\r\n b",
            "a\r\n\tb",
            "a\0b",
            "a\tb",
            "a\u{7f}b",
            "a\u{85}b",
            "a\u{061c}b",
            "a\u{200e}b",
            "a\u{200f}b",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{202a}b",
            "a\u{202e}b",
            "a\u{2066}b",
            "a\u{2069}b",
        ] {
            for edit in writes("X-Team", value) {
                let result = HeaderBudget::default().admit(&[edit]);
                assert_eq!(result, Err(Error::InvalidValue));
                assert_eq!(format!("{result:?}"), "Err(InvalidValue)");
            }
        }
    }

    #[test]
    fn line_limit_counts_utf8_and_separator_but_excludes_crlf() {
        let exact = "é".repeat(496);
        let over = format!("{exact}!");
        let mut budget = HeaderBudget::default();
        assert_eq!(budget.admit(&writes("X-Ok", &exact)), Ok(()));
        for edit in writes("X-Ok", &over) {
            assert_eq!(budget.admit(&[edit]), Err(Error::LineTooLong));
        }
        assert_eq!(budget.added_bytes(), 2_000);
    }

    #[test]
    fn cumulative_limit_counts_crlf_replacements_and_duplicates_across_rules() {
        let mut budget = HeaderBudget::default();
        let full = "a".repeat(995);
        for _ in 0..8 {
            assert_eq!(budget.admit(&writes("X", &full)), Ok(()));
        }
        assert_eq!(budget.added_bytes(), 16_000);
        assert_eq!(budget.admit(&[Remove { name: "X" }]), Ok(()));
        let last = |value| Append { name: "X", value };
        let over = "b".repeat(380);
        let exact = "b".repeat(379);
        assert_eq!(budget.admit(&[last(&over)]), Err(Error::AddedBytesExceeded));
        assert_eq!(budget.admit(&[last(&exact)]), Ok(()));
        assert_eq!(budget.added_bytes(), MAX_ADDED_BYTES);
        assert_eq!(budget.admit(&[last("a")]), Err(Error::AddedBytesExceeded));
    }

    #[test]
    fn a_late_denial_or_oversized_batch_preserves_prior_accounting() {
        let mut budget = HeaderBudget::default();
        let edit = Set {
            name: "X",
            value: "a",
        };
        assert_eq!(budget.admit(&[edit; MAX_ACTIONS]), Ok(()));
        assert_eq!(
            budget.admit(&[edit; MAX_ACTIONS + 1]),
            Err(Error::TooManyActions)
        );
        assert_eq!(
            budget.admit(&[edit, Remove { name: "From" }]),
            Err(Error::ForbiddenHeader)
        );
        assert_eq!(budget.added_bytes(), 6 * MAX_ACTIONS);
    }
}
