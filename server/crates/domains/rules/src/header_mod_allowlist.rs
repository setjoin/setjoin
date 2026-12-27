//! Validate one authorized transport rule's expanded header edits before applying
//! any of them. Supply prefixes from trusted configuration independent of the
//! rule. The caller owns message size checks, serialization and signing.
#![forbid(unsafe_code)]

pub use crate::header_stamp_guard::{MAX_ACTIONS, MAX_LINE_BYTES};

pub const MAX_PREFIXES: usize = 128;
pub const MAX_NAME_BYTES: usize = 128;

#[derive(Clone, Copy)]
pub enum HeaderModification<'a> {
    /// Replace all occurrences with a single field.
    Set { name: &'a str, value: &'a str },
    /// Add a separate field, preserving existing occurrences.
    Append { name: &'a str, value: &'a str },
    /// Drop every occurrence, ignoring ASCII case.
    Remove { name: &'a str },
}

/// Diagnostics never include message or configuration data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Limit,
    InvalidPrefix,
    InvalidName,
    NotAllowed,
    InvalidValue,
}

// Use the stamp guard's conservative subset of RFC 5322 ftext. Requiring
// complete segments also excludes wildcard policies and empty suffixes.
fn valid_name(name: &str) -> bool {
    name.split('-')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
}

// Only X- namespaces can be granted. This excludes all standard identity,
// trace, authentication and MIME fields, including future ARC-* and Content-*.
// Reserve entire X- families so a shorter grant cannot expose a protected
// field such as X-Original-To or X-MS-Exchange-Organization-AuthAs.
fn valid_prefix(prefix: &str) -> bool {
    let Some(stem) = prefix.strip_suffix('-') else {
        return false;
    };
    let Some((x, namespace)) = stem.split_once('-') else {
        return false;
    };
    if !x.eq_ignore_ascii_case("X") || !valid_name(namespace) {
        return false;
    }
    let root = namespace
        .split_once('-')
        .map_or(namespace, |(root, _)| root);
    const RESERVED: &[&str] = &[
        "antiphish",
        "arc",
        "auth",
        "authentication",
        "auto",
        "content",
        "delivered",
        "dkim",
        "dmarc",
        "domainkey",
        "envelope",
        "failed",
        "forefront",
        "forwarded",
        "from",
        "journal",
        "linkprotect",
        "loop",
        "mailing",
        "mailserver",
        "microsoft",
        "mime",
        "ms",
        "original",
        "originating",
        "received",
        "return",
        "sender",
        "setjoin",
        "spam",
        "spf",
        "virus",
    ];
    !RESERVED.iter().any(|key| root.eq_ignore_ascii_case(key))
}

fn check_value(name: &str, value: &str) -> Result<(), Error> {
    // Count UTF-8 bytes including ": " and excluding the terminating CRLF.
    name.len()
        .checked_add(2)
        .and_then(|n| n.checked_add(value.len()))
        .filter(|&n| n <= MAX_LINE_BYTES)
        .ok_or(Error::Limit)?;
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
    Ok(())
}

/// Check the whole policy even for an empty batch. Each prefix must include
/// a namespace and its final hyphen (for example, `X-Team-`). Matching is
/// literal and ASCII case-insensitive. An empty list grants no edits.
///
/// Names use nonempty ASCII alphanumeric segments separated by hyphens.
/// Set and append require nonblank single-line values. Each complete field
/// must fit in [`MAX_LINE_BYTES`] octets, counting the colon and space.
pub fn validate(
    modifications: &[HeaderModification<'_>],
    allowed_prefixes: &[&str],
) -> Result<(), Error> {
    if allowed_prefixes.len() > MAX_PREFIXES {
        return Err(Error::Limit);
    }
    for prefix in allowed_prefixes {
        // Leave room for at least one byte after the prefix.
        if prefix.len() >= MAX_NAME_BYTES {
            return Err(Error::Limit);
        }
        if !valid_prefix(prefix) {
            return Err(Error::InvalidPrefix);
        }
    }
    if modifications.len() > MAX_ACTIONS {
        return Err(Error::Limit);
    }
    for &edit in modifications {
        let (name, value) = match edit {
            HeaderModification::Set { name, value }
            | HeaderModification::Append { name, value } => (name, Some(value)),
            HeaderModification::Remove { name } => (name, None),
        };
        if name.len() > MAX_NAME_BYTES {
            return Err(Error::Limit);
        }
        if !valid_name(name) {
            return Err(Error::InvalidName);
        }
        if !allowed_prefixes.iter().any(|prefix| {
            name.get(..prefix.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
        }) {
            return Err(Error::NotAllowed);
        }
        if let Some(value) = value {
            check_value(name, value)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use HeaderModification::{Append, Remove, Set};

    const PREFIXES: &[&str] = &["X-Team-", "x-Rule-Dept-"];
    const NAME: &str = "x-TEAM-Review";

    fn edits(name: &str) -> [HeaderModification<'_>; 3] {
        [
            Set { name, value: "ok" },
            Append { name, value: "ok" },
            Remove { name },
        ]
    }

    #[test]
    fn checks_every_edit_against_literal_namespace_boundaries() {
        assert_eq!(validate(&edits(NAME), PREFIXES), Ok(()));
        let first = Append {
            name: "X-RuLe-DEPT-Check-2",
            value: "Review: 已通过",
        };
        assert_eq!(validate(&[first], PREFIXES), Ok(()));
        for name in ["X-Team", "X-Team2-Flag", "X-Rule-Flag", "Y-X-Team-Flag"] {
            for edit in edits(name) {
                assert_eq!(validate(&[first, edit], PREFIXES), Err(Error::NotAllowed));
            }
        }
        for edit in edits(NAME) {
            assert_eq!(validate(&[edit], &[]), Err(Error::NotAllowed));
        }
    }

    #[test]
    fn protected_fields_are_outside_every_grant() {
        for name in [
            "fRoM",
            "Sender",
            "Reply-To",
            "Bcc",
            "Message-ID",
            "Received",
            "Received-SPF",
            "DKIM-Signature",
            "ARC-Seal",
            "aRc-Future-Field",
            "Authentication-Results",
            "Return-Path",
            "MIME-Version",
            "mImE-Future",
            "Content-Type",
            "CONTENT-Transfer-Encoding",
            "X-Original-To",
            "X-Received",
            "X-Setjoin-Trace",
        ] {
            for edit in edits(name) {
                assert_eq!(validate(&[edit], PREFIXES), Err(Error::NotAllowed));
            }
        }
    }

    #[test]
    fn invalid_or_reserved_grant_rejects_even_an_unused_policy_entry() {
        for prefix in [
            "",
            "*",
            "X-",
            "X-*-",
            "X-Team",
            "X--",
            "X-Team--",
            "Team-",
            "Content-",
            "X-Téam-",
            " X-Team-",
            "X-Team:-",
            "X-Team\r\n-",
            "X-Team\u{202e}-",
            "X-Authentication-",
            "X-Dkim-",
            "X-Dmarc-",
            "X-DomainKey-",
            "X-SPF-",
            "X-Original-",
            "X-Original-Authentication-",
            "x-eNvElOpE-",
            "X-Received-",
            "X-MS-",
            "X-MS-Exchange-Organization-",
            "X-Microsoft-",
            "X-Forefront-",
            "X-Auto-",
            "X-SeTjOiN-",
            "X-Journal-",
            "X-Originating-",
            "X-Loop-",
            "X-Mailing-",
            "x-MaiLing-List-",
            "X-Failed-",
            "X-FAILED-Recipients-",
            "X-Virus-",
            "x-virus-scanned-",
        ] {
            let policy = ["X-Team-", prefix];
            assert_eq!(validate(&[], &policy), Err(Error::InvalidPrefix));
            assert_eq!(validate(&edits(NAME), &policy), Err(Error::InvalidPrefix));
        }
    }

    #[test]
    fn malformed_targets_fail_for_all_operations() {
        for name in [
            "",
            "X-Team-",
            "X-Team--Tag",
            "X-Team-*",
            "X-Team-Tag:",
            "X-Team-Täg",
            "X-Team-Tag ",
            "X-Team-\tTag",
            "X-Team-\0Tag",
            "X-Team-Tag\r\nBcc",
            "X-Team-\u{2028}Tag",
            "X-Team-\u{2069}Tag",
        ] {
            for edit in edits(name) {
                assert_eq!(validate(&[edit], PREFIXES), Err(Error::InvalidName));
            }
        }
    }

    #[test]
    fn set_and_append_reject_blank_values_injection_and_direction_controls() {
        for value in [
            "",
            "  ",
            "a\rb",
            "a\nb",
            "a\r\nBcc: b",
            "a\r\n b",
            "a\tb",
            "a\0b",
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
            for edit in [Set { name: NAME, value }, Append { name: NAME, value }] {
                assert_eq!(validate(&[edit], PREFIXES), Err(Error::InvalidValue));
            }
        }
    }

    #[test]
    fn counts_separator_and_utf8_octets_for_each_written_line() {
        let name = "X-Team-A";
        let value = "é".repeat(494);
        let over = format!("{value}a");
        for (value, expected) in [(value.as_str(), Ok(())), (over.as_str(), Err(Error::Limit))] {
            for edit in [Set { name, value }, Append { name, value }] {
                assert_eq!(validate(&[edit], PREFIXES), expected);
            }
        }
    }

    #[test]
    fn bounds_names_prefixes_and_batch_sizes() {
        let prefix = format!("X-{}-", "a".repeat(MAX_NAME_BYTES - 4));
        let name = format!("{prefix}1");
        let remove = Remove { name: &name };
        assert_eq!(
            validate(&[remove; MAX_ACTIONS], &[prefix.as_str(); MAX_PREFIXES]),
            Ok(())
        );
        assert_eq!(
            validate(&[remove; MAX_ACTIONS + 1], &[&prefix]),
            Err(Error::Limit)
        );
        assert_eq!(
            validate(&[], &[prefix.as_str(); MAX_PREFIXES + 1]),
            Err(Error::Limit)
        );
        assert_eq!(validate(&[], &[&name]), Err(Error::Limit));
        for edit in edits(&format!("{name}2")) {
            assert_eq!(validate(&[edit], &[&prefix]), Err(Error::Limit));
        }
    }
}
