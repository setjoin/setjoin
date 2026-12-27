//! In-memory SetHeader and RemoveHeader for an authorized transport rule.
//! Supply exact field names from trusted configuration, independently of the
//! rule. The caller owns MIME decoding, authorization and subsequent signing.
#![forbid(unsafe_code)]

pub use crate::transport_actions::HeaderAction;
use crate::transport_actions::{ActionError, HeaderPolicy};

pub const MAX_ACTIONS: usize = 20;
pub const MAX_HEADERS: usize = 128;
pub const MAX_ALLOWLIST_NAMES: usize = 128;
/// Sum of serialized fields, including ": " and each terminating CRLF.
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Single-line RFC 5322 field, including ": " but excluding CRLF.
pub const MAX_LINE_BYTES: usize = 998;

/// Errors contain no field names, values or policy contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Limit,
    NotAllowed,
    UnsupportedAction,
    Header(ActionError),
}

fn check_name(name: &str) -> Result<(), Error> {
    if name.len() > MAX_LINE_BYTES - 2 {
        return Err(Error::Limit);
    }
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(Error::Header(ActionError::InvalidHeaderName));
    }
    Ok(())
}

// HeaderPolicy handles CR/LF, other C0/C1 controls and line separators.
// Also reject horizontal tabs and Unicode bidi controls in this guard.
fn check_value(value: &str) -> Result<(), Error> {
    if value.len() > MAX_LINE_BYTES {
        return Err(Error::Limit);
    }
    if value.chars().any(|c| {
        matches!(
            c,
            '\t' | '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
    }) {
        return Err(Error::Header(ActionError::InvalidHeaderValue));
    }
    Ok(())
}

fn check_block(headers: &[(String, String)]) -> Result<(), Error> {
    if headers.len() > MAX_HEADERS {
        return Err(Error::Limit);
    }
    let mut remaining = MAX_HEADER_BYTES;
    for (name, value) in headers {
        let line = name
            .len()
            .checked_add(2)
            .and_then(|n| n.checked_add(value.len()))
            .filter(|&n| n <= MAX_LINE_BYTES)
            .ok_or(Error::Limit)?;
        remaining = remaining
            .checked_sub(line)
            .and_then(|n| n.checked_sub(2))
            .ok_or(Error::Limit)?;
    }
    Ok(())
}

// HeaderPolicy already protects authentication, trace, identity and MIME
// fields. Also preserve journal markers, loop suppression and reply metadata.
fn additionally_protected(name: &str) -> bool {
    let key = name.to_ascii_lowercase();
    matches!(
        key.as_str(),
        "x-ms-journal-report"
            | "auto-submitted"
            | "x-auto-response-suppress"
            | "x-loop"
            | "precedence"
            | "original-authentication-results"
            | "x-original-authentication-results"
            | "x-authentication-results"
            | "bimi-location"
            | "bimi-indicator"
            | "tls-required"
            | "x-forefront-antispam-report"
            | "x-microsoft-antispam"
            | "x-antiphish"
            | "errors-to"
            | "return-receipt-to"
            | "disposition-notification-to"
            | "subject"
            | "in-reply-to"
            | "references"
    ) || key.starts_with("x-ms-exchange-")
}

/// Apply ordered edits atomically to unfolded, single-line fields. An empty
/// allowlist permits no edits. Allowlist entries and targets use only ASCII
/// letters, digits and hyphens. Names match exactly, ignoring ASCII case.
/// Set replaces the first occurrence and drops duplicates, or appends a new
/// field. Remove drops all occurrences. Every intermediate block must fit.
pub fn apply(
    headers: &mut Vec<(String, String)>,
    actions: &[HeaderAction<'_>],
    allowlist: &[&str],
) -> Result<(), Error> {
    if actions.len() > MAX_ACTIONS || allowlist.len() > MAX_ALLOWLIST_NAMES {
        return Err(Error::Limit);
    }
    for name in allowlist {
        check_name(name)?;
    }
    check_block(headers)?;
    for (_, value) in headers.iter() {
        check_value(value)?;
    }
    let policy = HeaderPolicy::default();
    if actions.is_empty() {
        return policy.apply(headers, &[]).map_err(Error::Header);
    }

    let mut staged = headers.clone();
    for action in actions {
        let name = match *action {
            HeaderAction::SetHeader { name, value } => {
                check_value(value)?;
                name
            }
            HeaderAction::RemoveHeader { name } => name,
            HeaderAction::PrependHeader { .. } => return Err(Error::UnsupportedAction),
        };
        check_name(name)?;
        if !allowlist.iter().any(|key| key.eq_ignore_ascii_case(name)) {
            return Err(Error::NotAllowed);
        }
        if additionally_protected(name) {
            return Err(Error::Header(ActionError::ProtectedHeader));
        }
        // Validates the original fields and the edit before changing the copy.
        policy
            .apply(&mut staged, std::slice::from_ref(action))
            .map_err(Error::Header)?;
        check_block(&staged)?;
    }
    *headers = staged;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use HeaderAction::{PrependHeader, RemoveHeader, SetHeader};

    fn field(name: &str, value: &str) -> (String, String) {
        (name.into(), value.into())
    }

    const SET: HeaderAction<'static> = SetHeader {
        name: "X-Tag",
        value: "new",
    };
    const REMOVE: HeaderAction<'static> = RemoveHeader { name: "x-tag" };

    #[test]
    fn ordered_edits_collapse_duplicates_and_preserve_other_fields() {
        let mut headers = vec![
            field("Received", "first"),
            field("x-TAG", "old"),
            field("X-Temp", "one"),
            field("Received", "second"),
            field("X-Tag", "duplicate"),
            field("x-temp", "two"),
        ];
        let edits = [
            SET,
            RemoveHeader { name: "X-TEMP" },
            SetHeader {
                name: "X-Reviewed",
                value: "é: ok",
            },
        ];
        assert_eq!(
            apply(&mut headers, &edits, &["X-TAG", "X-Temp", "x-reviewed"]),
            Ok(())
        );
        assert_eq!(
            headers,
            [
                field("Received", "first"),
                field("X-Tag", "new"),
                field("Received", "second"),
                field("X-Reviewed", "é: ok"),
            ]
        );
    }

    #[test]
    fn protected_names_override_explicit_permission_for_both_actions() {
        for name in [
            "Authentication-Results",
            "X-Authentication-Results",
            "BIMI-Location",
            "BIMI-Indicator",
            "TLS-Required",
            "X-Forefront-Antispam-Report",
            "X-Microsoft-Antispam",
            "dKiM-Signature",
            "ARC-Seal",
            "arc-Message-Signature",
            "ARC-Authentication-Results",
            "aRc-Future-Field",
            "rEcEiVeD",
            "X-MS-Journal-Report",
            "aUtO-Submitted",
            "Received-SPF",
            "Return-Path",
            "From",
            "Content-Type",
            "X-MS-Exchange-Inbox-Rules-Loop",
            "X-Auto-Response-Suppress",
            "X-Setjoin-Trace",
        ] {
            let original = vec![field(name, "original")];
            let mut headers = original.clone();
            for action in [SetHeader { name, value: "new" }, RemoveHeader { name }] {
                assert_eq!(
                    apply(
                        &mut headers,
                        &[SET, action],
                        &["X-Tag", &name.to_ascii_uppercase()]
                    ),
                    Err(Error::Header(ActionError::ProtectedHeader)),
                    "{name}"
                );
                assert_eq!(headers, original);
            }
        }
    }

    #[test]
    fn requires_exact_permission_and_rejects_prepend() {
        let original = vec![field("X-Tag", "old")];
        let mut headers = original.clone();
        for action in [SET, REMOVE] {
            for allowlist in [&[][..], &["X-Ta", "X-Tag-Other"]] {
                assert_eq!(
                    apply(&mut headers, &[action], allowlist),
                    Err(Error::NotAllowed)
                );
            }
        }
        let prepend = PrependHeader {
            name: "X-Tag",
            value: "new",
        };
        assert_eq!(
            apply(&mut headers, &[REMOVE, prepend], &["X-Tag"]),
            Err(Error::UnsupportedAction)
        );
        assert_eq!(headers, original);
    }

    #[test]
    fn invalid_names_in_rules_or_configuration_reject_the_batch() {
        for name in [
            "",
            "*",
            "X-*",
            "X:Tag",
            " X-Tag",
            "X-Tag ",
            "X-\tTag",
            "X-\0Tag",
            "X-Tag\r\nBcc",
            "X-Tág",
        ] {
            let mut headers = Vec::new();
            let invalid = Err(Error::Header(ActionError::InvalidHeaderName));
            assert_eq!(apply(&mut headers, &[SET], &["X-Tag", name]), invalid);
            for action in [RemoveHeader { name }, SetHeader { name, value: "ok" }] {
                assert_eq!(apply(&mut headers, &[SET, action], &["X-Tag"]), invalid);
            }
            assert!(headers.is_empty());
        }
    }

    #[test]
    fn controls_and_line_separators_fail_even_on_existing_fields() {
        for value in [
            "a\rb",
            "a\nb",
            "a\r\nBcc: b",
            "a\r\n b",
            "\t",
            "\0",
            "\u{1f}",
            "\u{7f}",
            "\u{85}",
            "\u{2028}",
            "\u{2029}",
            "\u{061c}",
            "\u{200f}",
            "\u{202e}",
            "\u{2066}",
        ] {
            let invalid = Err(Error::Header(ActionError::InvalidHeaderValue));
            let mut headers = Vec::new();
            let bad = SetHeader {
                name: "X-Tag",
                value,
            };
            assert_eq!(apply(&mut headers, &[SET, bad], &["X-Tag"]), invalid);
            assert!(headers.is_empty());
            headers.push(field("X-Tag", value));
            assert_eq!(apply(&mut headers, &[], &[]), invalid);
            assert_eq!(apply(&mut headers, &[REMOVE], &["X-Tag"]), invalid);
            assert_eq!(headers, [field("X-Tag", value)]);
        }
    }

    #[test]
    fn line_limit_counts_utf8_octets_and_separator() {
        let value = "é".repeat(496);
        let mut headers = Vec::new();
        let set = |value| SetHeader {
            name: "X-Ok",
            value,
        };
        let too_long = format!("{value}!");
        assert_eq!(apply(&mut headers, &[set(&value)], &["X-Ok"]), Ok(()));
        assert_eq!(
            apply(&mut headers, &[set(&too_long)], &["X-Ok"]),
            Err(Error::Header(ActionError::HeaderTooLong))
        );
        assert_eq!(headers, [field("X-Ok", &value)]);
        let oversized = "x".repeat(MAX_LINE_BYTES);
        assert_eq!(apply(&mut headers, &[], &[&oversized]), Err(Error::Limit));
        assert_eq!(
            apply(
                &mut headers,
                &[set(&"a".repeat(MAX_LINE_BYTES + 1))],
                &["X-Ok"]
            ),
            Err(Error::Limit)
        );
        assert_eq!(
            apply(
                &mut headers,
                &[RemoveHeader { name: &oversized }],
                &["X-Ok"]
            ),
            Err(Error::Limit)
        );
    }

    #[test]
    fn count_caps_apply_before_and_during_edits() {
        let original = vec![field("X-Other", "a"); MAX_HEADERS];
        let mut headers = original.clone();
        let allowed = ["X-Tag"; MAX_ALLOWLIST_NAMES];
        assert_eq!(
            apply(&mut headers, &[REMOVE; MAX_ACTIONS], &allowed),
            Ok(())
        );
        assert_eq!(
            apply(&mut headers, &[REMOVE; MAX_ACTIONS + 1], &allowed),
            Err(Error::Limit)
        );
        assert_eq!(
            apply(&mut headers, &[REMOVE], &["X-Tag"; MAX_ALLOWLIST_NAMES + 1]),
            Err(Error::Limit)
        );
        assert_eq!(
            apply(&mut headers, &[SET, REMOVE], &allowed),
            Err(Error::Limit)
        );
        assert_eq!(headers, original);
        headers.push(field("X-Tag", "old"));
        assert_eq!(apply(&mut headers, &[REMOVE], &allowed), Err(Error::Limit));
        assert_eq!(headers.len(), MAX_HEADERS + 1);
    }

    #[test]
    fn total_counts_crlf_and_cannot_be_exceeded_temporarily() {
        // 65 full 1,000-byte fields and one 536-byte field.
        let mut headers = vec![field("X", &"a".repeat(995)); 65];
        headers.push(field("X-Tag", &"b".repeat(527)));
        let original = headers.clone();
        assert_eq!(apply(&mut headers, &[], &[]), Ok(()));
        let larger = "b".repeat(528);
        let edit = SetHeader {
            name: "X-Tag",
            value: &larger,
        };
        assert_eq!(
            apply(&mut headers, &[edit, REMOVE], &["X-Tag"]),
            Err(Error::Limit)
        );
        assert_eq!(headers, original);
        assert_eq!(apply(&mut headers, &[REMOVE, SET], &["X-Tag"]), Ok(()));
        assert_eq!(headers.last(), Some(&field("X-Tag", "new")));
        let mut oversized = original;
        oversized.push(field("X", ""));
        assert_eq!(
            apply(&mut oversized, &[REMOVE], &["X-Tag"]),
            Err(Error::Limit)
        );
    }
}
