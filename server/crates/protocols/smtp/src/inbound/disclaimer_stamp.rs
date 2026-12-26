//! In-memory actions for an authorized transport rule. The caller classifies
//! the original message before decoding editable parts, owns MIME serialization
//! and signs only after all edits. No delivery or policy lookup happens here.
#![forbid(unsafe_code)]

const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_DISCLAIMER_CHARS: usize = 5_000;
const MAX_HEADER_BYTES: usize = 998; // Excludes terminating CRLF.
const MAX_UNFOLDED_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 256;
const MAX_ACTIONS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    Prepend,
    Append,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fallback {
    Wrap,
    Ignore,
    Reject,
}

#[derive(Clone, Copy)]
pub struct Disclaimer<'a> {
    /// Stable, positive transport rule ID, independent of placement.
    pub rule_id: i64,
    pub placement: Placement,
    /// Expanded, unescaped text, including any dynamic fields.
    pub text: &'a str,
    pub fallback: Fallback,
}

/// Pass decoded UTF-8 text or the contents of the HTML body element.
/// Opaque variants borrow the complete original message, including headers.
/// Preserve the wrapper on retries so only its outer notice is edited.
#[derive(PartialEq, Eq)]
pub enum Body<'a> {
    PlainText(String),
    Html(String),
    Signed(&'a [u8]),
    Encrypted(&'a [u8]),
    Unsupported(&'a [u8]),
    /// Multipart/mixed with a text/plain notice and a message/rfc822 attachment.
    Wrapped {
        notice: String,
        original_message: &'a [u8],
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Stamped,
    AlreadyStamped,
    Wrapped,
    Ignored,
}

/// Deliberately omit message content and rule fields from errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StampError {
    LimitExceeded,
    InvalidRuleId,
    InvalidDisclaimer,
    InvalidBody,
    ConflictingMarker,
    Rejected,
    InvalidHeaderName,
    InvalidHeaderValue,
    ProtectedHeader,
}

fn normalized_text(rule: Disclaimer<'_>) -> Result<String, StampError> {
    if rule.rule_id <= 0 {
        return Err(StampError::InvalidRuleId);
    }
    let text = rule.text;
    if text.len() > 4 * MAX_DISCLAIMER_CHARS || text.chars().count() > MAX_DISCLAIMER_CHARS {
        return Err(StampError::LimitExceeded);
    }
    if text.trim().is_empty()
        || text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
    {
        return Err(StampError::InvalidDisclaimer);
    }
    Ok(text.replace("\r\n", "\n").replace('\r', "\n"))
}

// Keep the marker and block formats compatible with rules::transport_actions.
fn plain_block(body: &str, id: i64, text: &str) -> Result<Option<String>, StampError> {
    if text
        .lines()
        .any(|line| line.starts_with("[setjoin-disclaimer:"))
    {
        return Err(StampError::InvalidDisclaimer);
    }
    let marker = format!("[setjoin-disclaimer:{id}]");
    if has_plain_block(body, &marker, text)? {
        return Ok(None);
    }
    Ok(Some(format!("{marker}\r\n{}", text.replace('\n', "\r\n"))))
}

// A marker is a retry hint, never proof of origin. Fail closed on stale,
// incomplete or duplicate blocks rather than silently suppressing the rule.
fn has_plain_block(body: &str, marker: &str, text: &str) -> Result<bool, StampError> {
    // Preserve trailing empty lines and tolerate a CRLF to LF round trip.
    let mut lines = body
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line));
    let mut found = false;
    while let Some(line) = lines.next() {
        if line == marker {
            if found
                || !text
                    .split('\n')
                    .all(|expected| lines.next() == Some(expected))
            {
                return Err(StampError::ConflictingMarker);
            }
            found = true;
        }
    }
    Ok(found)
}

fn html_block(body: &str, id: i64, text: &str) -> Result<Option<String>, StampError> {
    let marker = format!("<!--setjoin-disclaimer:{id}-->");
    let mut block = format!("{marker}<div>");
    for c in text.chars() {
        match c {
            '&' => block.push_str("&amp;"),
            '<' => block.push_str("&lt;"),
            '>' => block.push_str("&gt;"),
            '"' => block.push_str("&quot;"),
            '\'' => block.push_str("&#39;"),
            '\n' => block.push_str("<br>"),
            _ => block.push(c),
        }
    }
    block.push_str("</div>");
    let mut markers = body.match_indices(&marker);
    let Some((offset, _)) = markers.next() else {
        return Ok(Some(block));
    };
    if markers.next().is_some() || !body.get(offset..).is_some_and(|s| s.starts_with(&block)) {
        return Err(StampError::ConflictingMarker);
    }
    Ok(None)
}

fn check_size(current: usize, extra: usize) -> Result<usize, StampError> {
    current
        .checked_add(extra)
        .filter(|&n| n <= MAX_BODY_BYTES)
        .ok_or(StampError::LimitExceeded)
}

/// Apply one rule atomically. The decoded body (including an opaque original
/// when wrapped) is limited to 16 MiB and the notice to 5,000 Unicode scalars.
/// Reject returns an error. Ignore and exact retries leave the input untouched.
pub fn apply_disclaimer(body: &mut Body<'_>, rule: Disclaimer<'_>) -> Result<Outcome, StampError> {
    let text = normalized_text(rule)?;
    let stamp = |content: &mut String, html, attachment_bytes| {
        let current = check_size(content.len(), attachment_bytes)?;
        if content.contains('\0') {
            return Err(StampError::InvalidBody);
        }
        let block = if html {
            html_block(content, rule.rule_id, &text)?
        } else {
            plain_block(content, rule.rule_id, &text)?
        };
        let Some(block) = block else {
            return Ok(Outcome::AlreadyStamped);
        };
        let separator = if html || content.is_empty() {
            ""
        } else {
            "\r\n"
        };
        check_size(check_size(current, separator.len())?, block.len())?;
        insert(content, block, separator, rule.placement);
        Ok(Outcome::Stamped)
    };
    match body {
        Body::PlainText(content) => stamp(content, false, 0),
        Body::Html(content) => stamp(content, true, 0),
        Body::Wrapped {
            notice,
            original_message,
        } => stamp(notice, false, original_message.len()),
        Body::Signed(original) | Body::Encrypted(original) | Body::Unsupported(original) => {
            match rule.fallback {
                Fallback::Ignore => Ok(Outcome::Ignored),
                Fallback::Reject => Err(StampError::Rejected),
                Fallback::Wrap => {
                    let mut notice = String::new();
                    stamp(&mut notice, false, original.len())?;
                    *body = Body::Wrapped {
                        notice,
                        original_message: original,
                    };
                    Ok(Outcome::Wrapped)
                }
            }
        }
    }
}

fn insert(content: &mut String, mut block: String, separator: &str, placement: Placement) {
    match placement {
        Placement::Prepend => {
            block.push_str(separator);
            block.push_str(content);
            *content = block;
        }
        Placement::Append => {
            content.push_str(separator);
            content.push_str(&block);
        }
    }
}

#[derive(Clone, Copy)]
pub enum HeaderAction<'a> {
    Set { name: &'a str, value: &'a str },
    Append { name: &'a str, value: &'a str },
    Remove { name: &'a str },
}

fn protected(name: &str) -> bool {
    let key = name.to_ascii_lowercase();
    matches!(
        key.as_str(),
        "from"
            | "sender"
            | "reply-to"
            | "to"
            | "cc"
            | "bcc"
            | "subject"
            | "date"
            | "message-id"
            | "in-reply-to"
            | "references"
            | "mime-version"
            | "received"
            | "return-path"
            | "delivered-to"
            | "x-original-to"
            | "x-received"
            | "received-spf"
            | "authentication-results"
            | "original-authentication-results"
            | "x-original-authentication-results"
            | "dkim-signature"
            | "domainkey-signature"
            | "x-antiphish"
            | "errors-to"
            | "return-receipt-to"
            | "disposition-notification-to"
            | "auto-submitted"
            | "x-auto-response-suppress"
            | "x-loop"
            | "precedence"
    ) || [
        "arc-",
        "resent-",
        "content-",
        "x-envelope-",
        "x-ms-exchange-",
        "x-setjoin-",
    ]
    .iter()
    .any(|prefix| key.starts_with(prefix))
}

enum FieldSource {
    Existing,
    Action,
}

fn validate_field(name: &str, value: &str, source: FieldSource) -> Result<(), StampError> {
    // Existing fields may span multiple wire lines. Reserve two bytes for ": ".
    let limit = match source {
        FieldSource::Existing => MAX_UNFOLDED_HEADER_BYTES,
        FieldSource::Action => MAX_HEADER_BYTES,
    };
    if name
        .len()
        .checked_add(value.len())
        .is_none_or(|n| n > limit - 2)
    {
        return Err(StampError::LimitExceeded);
    }
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
        return Err(StampError::InvalidHeaderName);
    }
    if value.chars().any(|c| match c {
        '\t' => matches!(source, FieldSource::Action),
        '\u{2028}' | '\u{2029}' => true,
        _ => c.is_control(),
    }) {
        return Err(StampError::InvalidHeaderValue);
    }
    Ok(())
}

/// Apply up to 64 ordered actions to at most 256 unfolded fields (16 KiB each).
/// Action fields must fit on a single 998-byte line without tabs. Set
/// replaces the first occurrence in place and drops duplicates. Append adds
/// a distinct value at the end. Remove drops all occurrences. Names compare
/// case-insensitively. A failed batch never publishes intermediate edits.
pub fn apply_headers(
    headers: &mut Vec<(String, String)>,
    actions: &[HeaderAction<'_>],
) -> Result<(), StampError> {
    if headers.len() > MAX_HEADERS || actions.len() > MAX_ACTIONS {
        return Err(StampError::LimitExceeded);
    }
    for (name, value) in headers.iter() {
        validate_field(name, value, FieldSource::Existing)?;
    }
    let mut edited = headers.clone();
    for &action in actions {
        let (name, value) = match action {
            HeaderAction::Set { name, value } | HeaderAction::Append { name, value } => {
                (name, value)
            }
            HeaderAction::Remove { name } => (name, ""),
        };
        validate_field(name, value, FieldSource::Action)?;
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(StampError::InvalidHeaderName);
        }
        if protected(name) {
            return Err(StampError::ProtectedHeader);
        }
        let mut present = false;
        edited.retain_mut(|(key, old)| {
            if !key.eq_ignore_ascii_case(name) {
                return true;
            }
            match action {
                HeaderAction::Remove { .. } => false,
                HeaderAction::Append { .. } => {
                    present |= old == value;
                    true
                }
                HeaderAction::Set { .. } if present => false,
                HeaderAction::Set { .. } => {
                    *key = name.to_owned();
                    *old = value.to_owned();
                    present = true;
                    true
                }
            }
        });
        if !present && !matches!(action, HeaderAction::Remove { .. }) {
            if edited.len() >= MAX_HEADERS {
                return Err(StampError::LimitExceeded);
            }
            edited.push((name.to_owned(), value.to_owned()));
        }
    }
    *headers = edited;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use HeaderAction::{Append, Remove, Set};

    fn rule(text: &str) -> Disclaimer<'_> {
        Disclaimer {
            rule_id: 7,
            placement: Placement::Append,
            text,
            fallback: Fallback::Wrap,
        }
    }

    #[test]
    fn both_placements_escape_only_html_and_survive_other_rules() {
        let text = "<&>\"'\r\n第二行";
        let plain = "[setjoin-disclaimer:7]\r\n<&>\"'\r\n第二行";
        let html = "<!--setjoin-disclaimer:7--><div>&lt;&amp;&gt;&quot;&#39;<br>第二行</div>";
        for placement in [Placement::Prepend, Placement::Append] {
            let mut first = rule(text);
            first.placement = placement;
            let original = "<p>Message &amp; more</p>";
            for (mut body, block, separator) in [
                (Body::PlainText(original.into()), plain, "\r\n"),
                (Body::Html(original.into()), html, ""),
            ] {
                assert_eq!(apply_disclaimer(&mut body, first), Ok(Outcome::Stamped));
                let expected = match placement {
                    Placement::Prepend => format!("{block}{separator}{original}"),
                    Placement::Append => format!("{original}{separator}{block}"),
                };
                assert!(matches!(&body, Body::PlainText(s) | Body::Html(s) if s == &expected));
                let other = Disclaimer {
                    rule_id: 70,
                    ..first
                };
                assert_eq!(apply_disclaimer(&mut body, other), Ok(Outcome::Stamped));
                for placement in [Placement::Prepend, Placement::Append] {
                    let retry = Disclaimer { placement, ..first };
                    assert_eq!(
                        apply_disclaimer(&mut body, retry),
                        Ok(Outcome::AlreadyStamped)
                    );
                }
            }
        }
    }

    #[test]
    fn plain_marker_requires_a_whole_line_and_accepts_lf_replay() {
        let mut body = Body::PlainText("see [setjoin-disclaimer:7]\nabc".into());
        assert_eq!(
            apply_disclaimer(&mut body, rule("abc\rdef\n")),
            Ok(Outcome::Stamped)
        );
        let Body::PlainText(content) = &mut body else {
            unreachable!()
        };
        assert_eq!(
            content,
            "see [setjoin-disclaimer:7]\nabc\r\n[setjoin-disclaimer:7]\r\nabc\r\ndef\r\n"
        );
        *content = content.replace("\r\n", "\n");
        assert_eq!(
            apply_disclaimer(&mut body, rule("abc\ndef\n")),
            Ok(Outcome::AlreadyStamped)
        );
    }

    #[test]
    fn stale_missing_or_duplicate_notices_fail_without_another_stamp() {
        for mut body in [
            Body::PlainText("[setjoin-disclaimer:7]".into()),
            Body::PlainText("[setjoin-disclaimer:7]\nold".into()),
            Body::PlainText("[setjoin-disclaimer:7]\nnew\n[setjoin-disclaimer:7]\nnew".into()),
            Body::Html("é<!--setjoin-disclaimer:7-->".into()),
            Body::Html("<!--setjoin-disclaimer:7--><div>old</div>".into()),
            Body::Html("<!--setjoin-disclaimer:7--><div>new</div>".repeat(2)),
        ] {
            assert_eq!(
                apply_disclaimer(&mut body, rule("new")),
                Err(StampError::ConflictingMarker)
            );
        }
    }

    #[test]
    fn all_opaque_bodies_obey_fallback_and_wrap_only_once() {
        let bytes = b"Subject: original\r\n\r\n[setjoin-disclaimer:7]\r\nold\0\xff";
        for make in [Body::Signed, Body::Encrypted, Body::Unsupported] {
            let mut body = make(bytes);
            let mut policy = rule("notice");
            policy.fallback = Fallback::Ignore;
            assert_eq!(apply_disclaimer(&mut body, policy), Ok(Outcome::Ignored));
            assert!(body == make(bytes));
            policy.fallback = Fallback::Reject;
            assert_eq!(
                apply_disclaimer(&mut body, policy),
                Err(StampError::Rejected)
            );
            assert!(body == make(bytes));
            policy.fallback = Fallback::Wrap;
            assert_eq!(apply_disclaimer(&mut body, policy), Ok(Outcome::Wrapped));
            assert_eq!(
                apply_disclaimer(&mut body, policy),
                Ok(Outcome::AlreadyStamped)
            );
            assert!(
                body == Body::Wrapped {
                    notice: "[setjoin-disclaimer:7]\r\nnotice".into(),
                    original_message: bytes,
                }
            );
        }
    }

    #[test]
    fn invalid_input_and_marker_injection_leave_body_intact() {
        let mut body = Body::PlainText(String::new());
        for text in ["", "\t \n", "a\0b", "x\u{7f}", "a\r[setjoin-disclaimer:8]"] {
            assert_eq!(
                apply_disclaimer(&mut body, rule(text)),
                Err(StampError::InvalidDisclaimer)
            );
        }
        let invalid = Disclaimer {
            rule_id: 0,
            ..rule("text")
        };
        assert_eq!(
            apply_disclaimer(&mut body, invalid),
            Err(StampError::InvalidRuleId)
        );
        assert!(body == Body::PlainText(String::new()));
        let mut malformed = Body::Html("a\0b".into());
        assert_eq!(
            apply_disclaimer(&mut malformed, rule("text")),
            Err(StampError::InvalidBody)
        );
    }

    #[test]
    fn bounds_include_unicode_and_original_attachment() {
        let mut text = "😀".repeat(MAX_DISCLAIMER_CHARS);
        let mut body = Body::Html(String::new());
        assert_eq!(
            apply_disclaimer(&mut body, rule(&text)),
            Ok(Outcome::Stamped)
        );
        text.push('x');
        assert_eq!(
            apply_disclaimer(&mut body, rule(&text)),
            Err(StampError::LimitExceeded)
        );
        let full = "a".repeat(MAX_BODY_BYTES);
        let mut opaque = Body::Signed(full.as_bytes());
        assert_eq!(
            apply_disclaimer(&mut opaque, rule("text")),
            Err(StampError::LimitExceeded)
        );
        assert!(opaque == Body::Signed(full.as_bytes()));
        assert_eq!(check_size(usize::MAX, 1), Err(StampError::LimitExceeded));
    }

    #[test]
    fn exact_output_limit_counts_html_expansion_and_plain_separator() {
        const HTML_ROOM: usize =
            MAX_BODY_BYTES - "<!--setjoin-disclaimer:7--><div>&amp;</div>".len();
        const PLAIN_ROOM: usize = MAX_BODY_BYTES - "\r\n[setjoin-disclaimer:7]\r\n&".len();
        let check = |make: fn(String) -> Body<'static>, room| {
            let mut source = String::with_capacity(MAX_BODY_BYTES);
            source.push_str(&"a".repeat(room));
            source.push('x');
            let mut body = make(source);
            assert_eq!(
                apply_disclaimer(&mut body, rule("&")),
                Err(StampError::LimitExceeded)
            );
            let (Body::Html(content) | Body::PlainText(content)) = &mut body else {
                unreachable!()
            };
            assert_eq!(content.pop(), Some('x'));
            assert_eq!(content.len(), room);
            assert_eq!(apply_disclaimer(&mut body, rule("&")), Ok(Outcome::Stamped));
            assert_eq!(
                apply_disclaimer(&mut body, rule("&")),
                Ok(Outcome::AlreadyStamped)
            );
            assert!(
                matches!(body, Body::Html(s) | Body::PlainText(s) if s.len() == MAX_BODY_BYTES)
            );
        };
        check(Body::Html, HTML_ROOM);
        check(Body::PlainText, PLAIN_ROOM);
    }

    fn field(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    #[test]
    fn ordered_header_edits_preserve_unrelated_fields_and_replay() {
        let mut headers = vec![
            field("X-Tag", "old"),
            field("Subject", "original"),
            field("x-tag", "duplicate"),
            field("X-Temp", "delete"),
            field("x-TEMP", "delete too"),
        ];
        let edits = [
            Set {
                name: "X-Tag",
                value: "A",
            },
            Remove { name: "x-temp" },
            Set {
                name: "X-New",
                value: "yes",
            },
            Append {
                name: "x-tag",
                value: "B",
            },
        ];
        for _ in 0..2 {
            assert_eq!(apply_headers(&mut headers, &edits), Ok(()));
            assert_eq!(
                apply_headers(
                    &mut headers,
                    &[Append {
                        name: "X-TAG",
                        value: "B"
                    }]
                ),
                Ok(())
            );
            assert_eq!(
                headers,
                [
                    field("X-Tag", "A"),
                    field("Subject", "original"),
                    field("X-New", "yes"),
                    field("x-tag", "B"),
                ]
            );
        }
    }

    #[test]
    fn all_operations_protect_authentication_routing_and_mime() {
        for name in [
            "fRoM",
            "To",
            "Cc",
            "BCC",
            "Reply-To",
            "Sender",
            "Subject",
            "Date",
            "Message-ID",
            "Resent-To",
            "rEcEiVeD",
            "Return-Path",
            "Received-SPF",
            "Authentication-Results",
            "Original-Authentication-Results",
            "X-Original-Authentication-Results",
            "X-Loop",
            "Precedence",
            "DKIM-Signature",
            "ARC-Seal",
            "MIME-Version",
            "Content-Type",
            "Content-Transfer-Encoding",
            "X-Setjoin-Trace",
            "X-MS-Exchange-Organization-AuthAs",
        ] {
            for action in [
                Set { name, value: "v" },
                Append { name, value: "v" },
                Remove { name },
            ] {
                let mut headers = vec![field("X-Keep", "ok")];
                assert_eq!(
                    apply_headers(&mut headers, &[Remove { name: "X-Keep" }, action]),
                    Err(StampError::ProtectedHeader)
                );
                assert_eq!(headers, [field("X-Keep", "ok")]);
            }
        }
    }

    #[test]
    fn edits_preserve_long_unfolded_headers_and_bound_their_size() {
        let original: Vec<_> = [
            "DKIM-Signature",
            "Authentication-Results",
            "Received",
            "References",
        ]
        .into_iter()
        .map(|name| field(name, &"x\t".repeat(600)))
        .collect();
        let mut headers = original.clone();
        let tag = Set {
            name: "X-Tag",
            value: "ok",
        };
        assert_eq!(apply_headers(&mut headers, &[tag]), Ok(()));
        assert_eq!(headers.pop(), Some(field("X-Tag", "ok")));
        assert_eq!(headers, original);

        let name = "References";
        let value = "x".repeat(MAX_UNFOLDED_HEADER_BYTES - name.len() - 2);
        let mut headers = vec![field(name, &value)];
        assert_eq!(apply_headers(&mut headers, &[]), Ok(()));
        headers[0].1.push('x');
        assert_eq!(
            apply_headers(&mut headers, &[tag]),
            Err(StampError::LimitExceeded)
        );
    }

    #[test]
    fn reject_injection_in_actions_and_supplied_fields() {
        let mut headers = Vec::new();
        for name in ["", "X:a", "X a", "X\r\nBcc", "X\0", "X-é", "X\t"] {
            assert_eq!(
                apply_headers(&mut headers, &[Remove { name }]),
                Err(StampError::InvalidHeaderName)
            );
        }
        for value in [
            "a\r\nBcc: b",
            "\n",
            "\r",
            "\0",
            "\t",
            "\u{1f}",
            "\u{7f}",
            "\u{85}",
            "\u{2028}",
            "\u{2029}",
        ] {
            for action in [
                Set {
                    name: "X-Test",
                    value,
                },
                Append {
                    name: "X-Test",
                    value,
                },
            ] {
                assert_eq!(
                    apply_headers(&mut headers, &[action]),
                    Err(StampError::InvalidHeaderValue)
                );
            }
        }
        assert!(headers.is_empty());
        headers.push(field("X-Test", "a\nb"));
        assert_eq!(
            apply_headers(&mut headers, &[]),
            Err(StampError::InvalidHeaderValue)
        );
    }

    #[test]
    fn header_limits_count_octets_fields_and_actions() {
        let mut headers = Vec::new();
        let mut value = "é".repeat(497);
        let name = "XX";
        assert_eq!(
            apply_headers(
                &mut headers,
                &[Set {
                    name,
                    value: &value
                }]
            ),
            Ok(())
        );
        value.push('x');
        assert_eq!(
            apply_headers(
                &mut headers,
                &[Set {
                    name,
                    value: &value
                }]
            ),
            Err(StampError::LimitExceeded)
        );
        let mut full = vec![field("X-Tag", "a"); MAX_HEADERS];
        assert_eq!(
            apply_headers(&mut full, &[Append { name, value: "a" }]),
            Err(StampError::LimitExceeded)
        );
        assert_eq!(
            apply_headers(&mut full, &[Remove { name }; MAX_ACTIONS + 1]),
            Err(StampError::LimitExceeded)
        );
        assert_eq!(full.len(), MAX_HEADERS);
    }
}
