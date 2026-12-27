//! In-memory actions for an already authorized transport rule. The caller owns
//! MIME decoding, connector evidence, delivery and signing the resulting message.

use std::borrow::Cow;
use std::collections::BTreeSet;

/// Errors carry no message, policy text or matched values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionError {
    InvalidHeaderName,
    InvalidHeaderValue,
    HeaderTooLong,
    ProtectedHeader,
    InvalidRuleId,
    InvalidDisclaimer,
    ConflictingMarker,
    InvalidRecipientCount,
}

#[derive(Clone, Copy)]
pub enum HeaderAction<'a> {
    /// Replace the first occurrence in place, dropping duplicates. Append if absent.
    SetHeader { name: &'a str, value: &'a str },
    /// Remove all occurrences, including differently cased names.
    RemoveHeader { name: &'a str },
    /// Insert a new field at the front, preserving existing occurrences.
    PrependHeader { name: &'a str, value: &'a str },
}

/// Additional restrictions can only extend the built-in protections.
#[derive(Default)]
pub struct HeaderPolicy {
    additional: BTreeSet<String>,
}

// RFC 5322 single-line limit, reserving ": " and excluding the trailing CRLF.
const HEADER_CONTENT_LIMIT: usize = 998 - 2;

fn validate_name(name: &str) -> Result<(), ActionError> {
    // RFC 5322 section 3.6.8, field-name = 1*ftext (printable ASCII except ':').
    if name.is_empty() || !name.bytes().all(|b| matches!(b, 33..=57 | 59..=126)) {
        return Err(ActionError::InvalidHeaderName);
    }
    if name.len() > HEADER_CONTENT_LIMIT {
        return Err(ActionError::HeaderTooLong);
    }
    Ok(())
}

fn validate_field(name: &str, value: &str) -> Result<(), ActionError> {
    validate_name(name)?;
    if value.len() > HEADER_CONTENT_LIMIT - name.len() {
        return Err(ActionError::HeaderTooLong);
    }
    if !value
        .chars()
        .all(|c| c == '\t' || (!c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}')))
    {
        return Err(ActionError::InvalidHeaderValue);
    }
    Ok(())
}

impl HeaderPolicy {
    pub fn protect(&mut self, name: &str) -> Result<(), ActionError> {
        validate_name(name)?;
        self.additional.insert(name.to_ascii_lowercase());
        Ok(())
    }

    fn protected(&self, name: &str) -> bool {
        let key = name.to_ascii_lowercase();
        matches!(
            key.as_str(),
            "received"
                | "return-path"
                | "delivered-to"
                | "x-original-to"
                | "x-received"
                | "received-spf"
                | "authentication-results"
                | "dkim-signature"
                | "domainkey-signature"
                | "from"
                | "sender"
                | "reply-to"
                | "to"
                | "cc"
                | "bcc"
                | "date"
                | "message-id"
                | "mime-version"
        ) || key.starts_with("arc-")
            || key.starts_with("resent-")
            || key.starts_with("content-")
            || key.starts_with("x-envelope-")
            || key.starts_with("x-ms-exchange-organization-")
            || key.starts_with("x-setjoin-")
            || self.additional.contains(&key)
    }

    /// Validate the complete batch and the original single-line fields before
    /// the first edit. Actions run in order and preserve unrelated field order.
    pub fn apply(
        &self,
        headers: &mut Vec<(String, String)>,
        actions: &[HeaderAction<'_>],
    ) -> Result<(), ActionError> {
        use HeaderAction::*;
        for (name, value) in headers.iter() {
            validate_field(name, value)?;
        }
        for &action in actions {
            let name = match action {
                SetHeader { name, value } | PrependHeader { name, value } => {
                    validate_field(name, value)?;
                    name
                }
                RemoveHeader { name } => {
                    validate_name(name)?;
                    name
                }
            };
            if self.protected(name) {
                return Err(ActionError::ProtectedHeader);
            }
        }

        for &action in actions {
            match action {
                SetHeader { name, value } => {
                    let mut replaced = false;
                    headers.retain_mut(|field| {
                        if !field.0.eq_ignore_ascii_case(name) {
                            return true;
                        }
                        if replaced {
                            return false;
                        }
                        *field = (name.to_owned(), value.to_owned());
                        replaced = true;
                        true
                    });
                    if !replaced {
                        headers.push((name.to_owned(), value.to_owned()));
                    }
                }
                RemoveHeader { name } => {
                    headers.retain(|(key, _)| !key.eq_ignore_ascii_case(name));
                }
                PrependHeader { name, value } => {
                    headers.insert(0, (name.to_owned(), value.to_owned()));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFormat {
    PlainText,
    Html,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    Prepend,
    Append,
}

fn html_text(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            '\n' => escaped.push_str("<br>"),
            _ => escaped.push(c),
        }
    }
    escaped
}

fn has_plain_disclaimer(body: &str, marker: &str, text: &str) -> Result<bool, ActionError> {
    // A MIME round trip may change line endings. Match whole lines without
    // rewriting the original body or losing a final empty disclaimer line.
    let mut lines = body.split('\n').map(|s| s.strip_suffix('\r').unwrap_or(s));
    let mut found = false;
    while let Some(line) = lines.next() {
        if line == marker {
            if found
                || !text
                    .split('\n')
                    .all(|expected| lines.next() == Some(expected))
            {
                return Err(ActionError::ConflictingMarker);
            }
            found = true;
        }
    }
    Ok(found)
}

/// Apply to decoded plain text or an HTML body fragment. Pass the expanded
/// disclaimer as text, including all dynamic fields. Only the engine adds markup.
/// The caller is responsible for the original HTML fragment. Markers support
/// retries but cannot authenticate the source or visibility of existing content.
/// A rule ID identifies one disclaimer across both placements. Reject a stale
/// or forged marker with different content instead of silently skipping the rule.
pub fn apply_disclaimer<'a>(
    body: &'a str,
    rule_id: i64,
    format: BodyFormat,
    placement: Placement,
    text: &str,
) -> Result<Cow<'a, str>, ActionError> {
    if rule_id <= 0 {
        return Err(ActionError::InvalidRuleId);
    }
    if text.trim().is_empty() || text.contains('\0') || body.contains('\0') {
        return Err(ActionError::InvalidDisclaimer);
    }

    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let (block, separator) = match format {
        BodyFormat::PlainText => {
            let marker = format!("[setjoin-disclaimer:{rule_id}]");
            for line in text.lines() {
                if line.starts_with("[setjoin-disclaimer:") {
                    return Err(ActionError::InvalidDisclaimer);
                }
            }
            if has_plain_disclaimer(body, &marker, &text)? {
                return Ok(Cow::Borrowed(body));
            }
            (
                format!("{marker}\r\n{}", text.replace('\n', "\r\n")),
                "\r\n",
            )
        }
        BodyFormat::Html => {
            let marker = format!("<!--setjoin-disclaimer:{rule_id}-->");
            let block = format!("{marker}<div>{}</div>", html_text(&text));
            let mut occurrences = body.match_indices(&marker);
            if let Some((offset, _)) = occurrences.next() {
                if occurrences.next().is_some() || !body[offset..].starts_with(&block) {
                    return Err(ActionError::ConflictingMarker);
                }
                return Ok(Cow::Borrowed(body));
            }
            (block, "")
        }
    };

    if body.is_empty() {
        return Ok(Cow::Owned(block));
    }
    Ok(Cow::Owned(match placement {
        Placement::Prepend => format!("{block}{separator}{body}"),
        Placement::Append => format!("{body}{separator}{block}"),
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Low,
    Medium,
    High,
}

/// Closed categories keep rule names, predicate operands and DLP evidence out
/// of reports. Callers supply only the kind of match, never its raw content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchKind {
    Transport,
    Dlp,
}

#[derive(Debug, PartialEq, Eq)]
pub struct IncidentReport {
    pub rule_id: i64,
    pub severity: Severity,
    kind: MatchKind,
    pub recipient_count: usize,
}

impl IncidentReport {
    pub fn matched_rule_summary(&self) -> &'static str {
        match self.kind {
            MatchKind::Transport => "Transport rule matched [redacted]",
            MatchKind::Dlp => "DLP rule matched [redacted]",
        }
    }
}

/// Project a positive rule ID and a nonempty recipient set into metadata only.
pub fn build_incident_report(
    rule_id: i64,
    severity: Severity,
    kind: MatchKind,
    recipient_count: usize,
) -> Result<IncidentReport, ActionError> {
    if rule_id <= 0 {
        return Err(ActionError::InvalidRuleId);
    }
    if recipient_count == 0 {
        return Err(ActionError::InvalidRecipientCount);
    }
    Ok(IncidentReport {
        rule_id,
        severity,
        kind,
        recipient_count,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
    Internal,
}

#[derive(Clone, Copy)]
pub enum ConnectorScope<'a> {
    /// Explicitly includes mail without a connector.
    All,
    Only(&'a [&'a str]),
}

fn valid_connector(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Use authenticated routing metadata. Connector IDs are opaque, case-sensitive
/// tokens. A malformed allowlist invalidates the entire scope.
pub fn matches_scope(
    direction: Direction,
    scope: ConnectorScope<'_>,
    actual_direction: Direction,
    connector_id: Option<&str>,
) -> bool {
    if direction != actual_direction || !connector_id.is_none_or(valid_connector) {
        return false;
    }
    match scope {
        ConnectorScope::All => true,
        ConnectorScope::Only(ids) => {
            ids.iter().all(|id| valid_connector(id))
                && connector_id.is_some_and(|id| ids.contains(&id))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::BodyFormat::*;
    use super::Direction::*;
    use super::HeaderAction::*;
    use super::Placement::*;
    use super::*;

    fn field(name: &str, value: &str) -> (String, String) {
        (name.into(), value.into())
    }

    #[test]
    fn set_collapses_duplicates_in_place_and_appends_new_names() {
        let mut headers = vec![
            field("Received", "trace"),
            field("x-tag", "old"),
            field("Subject", "keep"),
            field("X-TAG", "older"),
        ];
        HeaderPolicy::default()
            .apply(
                &mut headers,
                &[
                    SetHeader {
                        name: "X-Tag",
                        value: "new",
                    },
                    SetHeader {
                        name: "X-Added",
                        value: "",
                    },
                ],
            )
            .unwrap();
        assert_eq!(
            headers,
            [
                field("Received", "trace"),
                field("X-Tag", "new"),
                field("Subject", "keep"),
                field("X-Added", ""),
            ]
        );
    }

    #[test]
    fn prepend_preserves_duplicates_and_remove_sees_prior_actions() {
        let policy = HeaderPolicy::default();
        let mut headers = vec![field("Subject", "keep"), field("X-Tag", "old")];
        policy
            .apply(
                &mut headers,
                &[
                    PrependHeader {
                        name: "X-Tag",
                        value: "first",
                    },
                    PrependHeader {
                        name: "X-Tag",
                        value: "second",
                    },
                ],
            )
            .unwrap();
        assert_eq!(
            headers,
            [
                field("X-Tag", "second"),
                field("X-Tag", "first"),
                field("Subject", "keep"),
                field("X-Tag", "old"),
            ]
        );
        policy
            .apply(
                &mut headers,
                &[
                    SetHeader {
                        name: "X-Temp",
                        value: "delete",
                    },
                    RemoveHeader { name: "x-temp" },
                    RemoveHeader { name: "x-TAG" },
                    RemoveHeader { name: "x-absent" },
                ],
            )
            .unwrap();
        assert_eq!(headers, [field("Subject", "keep")]);
    }

    #[test]
    fn field_names_accept_exactly_rfc_5322_ftext() {
        for byte in 0u8..=127 {
            let name = format!("X{}Field", char::from(byte));
            assert_eq!(
                validate_name(&name).is_ok(),
                byte.is_ascii_graphic() && byte != b':',
                "byte {byte}",
            );
        }
        for name in ["", "X-É", "X\r\nBcc", " name", "name ", "X\0Field"] {
            for action in [
                SetHeader { name, value: "ok" },
                PrependHeader { name, value: "ok" },
                RemoveHeader { name },
            ] {
                assert_eq!(
                    HeaderPolicy::default().apply(&mut Vec::new(), &[action]),
                    Err(ActionError::InvalidHeaderName)
                );
            }
        }
    }

    #[test]
    fn injection_rejects_entire_batch_without_echoing_input() {
        let policy = HeaderPolicy::default();
        let original = vec![field("Subject", "unchanged")];
        let mut headers = original.clone();
        for value in [
            "a\rb",
            "a\nb",
            "a\r\nBcc: b",
            "a\r\n b",
            "\0",
            "\u{7f}",
            "\u{85}",
            "\u{2028}",
            "\u{2029}",
        ] {
            for action in [
                SetHeader {
                    name: "X-Test",
                    value,
                },
                PrependHeader {
                    name: "X-Test",
                    value,
                },
            ] {
                assert_eq!(
                    policy.apply(&mut headers, &[RemoveHeader { name: "Subject" }, action]),
                    Err(ActionError::InvalidHeaderValue)
                );
                assert_eq!(headers, original);
            }
        }
        let mut malformed = vec![field("X-Existing", "a\nb")];
        assert_eq!(
            policy.apply(&mut malformed, &[]),
            Err(ActionError::InvalidHeaderValue)
        );
    }

    #[test]
    fn header_limit_counts_octets_and_separator() {
        assert_eq!(
            validate_field("X", &format!("\t{}", "é".repeat(497))),
            Ok(())
        );
        assert_eq!(
            validate_field("X", &"é".repeat(498)),
            Err(ActionError::HeaderTooLong)
        );
        assert_eq!(
            validate_name(&"A".repeat(997)),
            Err(ActionError::HeaderTooLong)
        );
    }

    #[test]
    fn protection_is_additive_and_case_insensitive_for_all_actions() {
        let mut policy = HeaderPolicy::default();
        assert_eq!(policy.protect("X:Bad"), Err(ActionError::InvalidHeaderName));
        policy.protect("X-Policy").unwrap();
        for name in [
            "DKIM-Signature",
            "rEcEiVeD",
            "Return-Path",
            "Received-SPF",
            "Authentication-Results",
            "ARC-Seal",
            "ARC-Message-Signature",
            "ARC-Authentication-Results",
            "From",
            "Resent-From",
            "Sender",
            "Bcc",
            "Message-Id",
            "Mime-Version",
            "Content-Type",
            "X-Setjoin-Trace",
            "X-POLICY",
        ] {
            for action in [
                SetHeader { name, value: "new" },
                PrependHeader { name, value: "new" },
                RemoveHeader { name },
            ] {
                let mut headers = vec![field("Subject", "keep")];
                assert_eq!(
                    policy.apply(&mut headers, &[RemoveHeader { name: "Subject" }, action]),
                    Err(ActionError::ProtectedHeader)
                );
                assert_eq!(headers, [field("Subject", "keep")]);
            }
        }
    }

    #[test]
    fn disclaimers_are_idempotent_across_placements_and_other_rules() {
        for (format, block, separator) in [
            (PlainText, "[setjoin-disclaimer:7]\r\nNotice", "\r\n"),
            (Html, "<!--setjoin-disclaimer:7--><div>Notice</div>", ""),
        ] {
            for placement in [Prepend, Append] {
                let once = apply_disclaimer("body", 7, format, placement, "Notice").unwrap();
                let expected = match placement {
                    Prepend => format!("{block}{separator}body"),
                    Append => format!("body{separator}{block}"),
                };
                assert_eq!(once, expected);
                let both = apply_disclaimer(&once, 70, format, placement, "Notice").unwrap();
                assert_eq!(both.matches("Notice").count(), 2);
                for replay in [Prepend, Append] {
                    let again = apply_disclaimer(&both, 7, format, replay, "Notice").unwrap();
                    assert!(matches!(again, Cow::Borrowed(_)));
                    assert_eq!(again, both);
                }
            }
            assert_eq!(
                apply_disclaimer("", 7, format, Append, "Notice").unwrap(),
                block
            );
        }
    }

    #[test]
    fn plain_text_needs_a_whole_marker_line_and_survives_newline_conversion() {
        let body = "mention [setjoin-disclaimer:1]\nNotice";
        let once = apply_disclaimer(body, 1, PlainText, Append, "<&>\nNotice").unwrap();
        assert_eq!(
            once,
            format!("{body}\r\n[setjoin-disclaimer:1]\r\n<&>\r\nNotice")
        );
        let lf = once.replace("\r\n", "\n");
        assert_eq!(
            apply_disclaimer(&lf, 1, PlainText, Append, "<&>\r\nNotice").unwrap(),
            lf
        );
    }

    #[test]
    fn html_escapes_every_dynamic_field_without_rewriting_body() {
        let once = apply_disclaimer(
            "<p>Original &amp; intact</p>",
            2,
            Html,
            Prepend,
            "</div><script>\"&'</script>\r\n<!--setjoin-disclaimer:3-->",
        )
        .unwrap();
        assert_eq!(once, concat!(
            "<!--setjoin-disclaimer:2--><div>&lt;/div&gt;&lt;script&gt;&quot;&amp;&#39;&lt;/script&gt;",
            "<br>&lt;!--setjoin-disclaimer:3--&gt;</div><p>Original &amp; intact</p>"
        ));
    }

    #[test]
    fn invalid_disclaimers_and_conflicting_markers_fail_closed() {
        for (format, marker) in [
            (PlainText, "[setjoin-disclaimer:5]"),
            (Html, "<!--setjoin-disclaimer:5-->"),
        ] {
            let apply = |body: &str| {
                apply_disclaimer(body, 5, format, Append, "Notice").map(Cow::into_owned)
            };
            assert_eq!(apply(marker), Err(ActionError::ConflictingMarker));
            let once = apply("").unwrap();
            assert_eq!(
                apply(&format!("{once}\r\n{once}")),
                Err(ActionError::ConflictingMarker)
            );
            assert_eq!(
                apply(&once.replace("Notice", "other")),
                Err(ActionError::ConflictingMarker)
            );
            assert_eq!(
                apply_disclaimer("", 0, format, Append, "Notice"),
                Err(ActionError::InvalidRuleId)
            );
            for text in ["", "\t ", "x\0y"] {
                assert_eq!(
                    apply_disclaimer("", 5, format, Append, text),
                    Err(ActionError::InvalidDisclaimer)
                );
            }
        }
        assert_eq!(
            apply_disclaimer("", 5, PlainText, Append, "ok\n[setjoin-disclaimer:6]"),
            Err(ActionError::InvalidDisclaimer)
        );
    }

    #[test]
    fn incident_payload_contains_only_allowlisted_metadata() {
        for (kind, summary) in [
            (MatchKind::Transport, "Transport rule matched [redacted]"),
            (MatchKind::Dlp, "DLP rule matched [redacted]"),
        ] {
            let report = build_incident_report(42, Severity::High, kind, 3).unwrap();
            assert_eq!(report.matched_rule_summary(), summary);
            assert_eq!(
                report,
                IncidentReport {
                    rule_id: 42,
                    severity: Severity::High,
                    kind,
                    recipient_count: 3,
                }
            );
        }
        assert_eq!(
            build_incident_report(-1, Severity::Medium, MatchKind::Dlp, 1),
            Err(ActionError::InvalidRuleId)
        );
        assert_eq!(
            build_incident_report(1, Severity::Low, MatchKind::Transport, 0),
            Err(ActionError::InvalidRecipientCount)
        );
    }

    #[test]
    fn connector_and_direction_must_both_match() {
        let scope = ConnectorScope::Only(&["edge-1", "edge-2"]);
        for required in [Inbound, Outbound, Internal] {
            for actual in [Inbound, Outbound, Internal] {
                assert_eq!(
                    matches_scope(required, scope, actual, Some("edge-2")),
                    required == actual
                );
                assert_eq!(
                    matches_scope(required, ConnectorScope::All, actual, None),
                    required == actual
                );
            }
            for connector in [None, Some("EDGE-1"), Some("edge"), Some("edge-3")] {
                assert!(!matches_scope(required, scope, required, connector));
            }
        }
    }

    #[test]
    fn invalid_or_empty_connector_lists_never_widen_scope() {
        use ConnectorScope::*;
        assert!(!matches_scope(Inbound, Only(&[]), Inbound, Some("edge")));
        for invalid in ["", "*", " edge", "edge\n", "edge\0"] {
            assert!(!matches_scope(Inbound, All, Inbound, Some(invalid)));
            assert!(!matches_scope(
                Inbound,
                Only(&["edge", invalid]),
                Inbound,
                Some("edge")
            ));
        }
    }
}
