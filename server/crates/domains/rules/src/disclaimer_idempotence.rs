//! Offline insertion for one authorized transport rule. The MIME owner supplies
//! complete decoded alternatives (HTML body fragments) or an opaque protected
//! envelope. Propagate protection from every enclosing MIME part. Never decode
//! and reserialize a protected envelope, or treat unknown protection as clear.
//!
//! Markers authenticate the rendered block across retries and other rule edits.
//! The caller owns the original HTML context, MIME wire limits and final signing.
#![forbid(unsafe_code)]

use crate::transport_actions::BodyFormat;
pub use crate::transport_actions::Placement;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeSet;

pub const MAX_BODY_BYTES: usize = 8 << 20;
/// Per variant, both as supplied and after escaping and CRLF expansion.
pub const MAX_DISCLAIMER_BYTES: usize = 16 * 1024;
const MAX_MARKERS: usize = 20;
const MAX_DEPTH: usize = 16;
const PREFIX: &str = "setjoin-disclaimer:";

/// Signed includes multipart/signed and opaque signed S/MIME. Encrypted
/// includes multipart/encrypted and enveloped S/MIME, even after decryption.
pub enum Envelope {
    Clear {
        plain: Option<String>,
        html: Option<String>,
    },
    Signed(Vec<u8>),
    Encrypted(Vec<u8>),
}

/// Supply at least one expanded variant. Missing HTML uses escaped text.
/// Missing text uses the validated HTML's text with paragraph and line breaks.
#[derive(Clone, Copy)]
pub struct Disclaimer<'a> {
    pub rule_id: i64,
    pub placement: Placement,
    pub plain: Option<&'a str>,
    pub html: Option<&'a str>,
}

/// Use a dedicated random tenant key and a stable, trusted delivery identity
/// shared by all hops and rules. Never take either from sender-supplied headers.
pub struct MarkerScope<'a> {
    pub key: &'a [u8; 32],
    pub message_id: [u8; 16],
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Outcome {
    Inserted,
    AlreadyPresent,
    Preserved,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidRule,
    InvalidBody,
    InvalidDisclaimer,
    InvalidHtml,
    ConflictingMarker,
    Limit,
}

/// Apply atomically. The byte budget covers the sum of decoded UTF-8 bodies,
/// including markers, wrappers, separators and CRLF expansion. An existing
/// block costs no additional bytes. Never emit a partial or truncated notice.
pub fn apply(
    envelope: &mut Envelope,
    rule: Disclaimer<'_>,
    scope: &MarkerScope<'_>,
    max_bytes: usize,
) -> Result<Outcome, Error> {
    if scope.key == &[0; 32] || scope.message_id == [0; 16] {
        return Err(Error::InvalidScope);
    }
    if rule.rule_id <= 0 {
        return Err(Error::InvalidRule);
    }
    if !(1..=MAX_BODY_BYTES).contains(&max_bytes) {
        return Err(Error::Limit);
    }
    let text = rule.plain.map(validate).transpose()?;
    let fragment = rule.html.map(validate).transpose()?;
    let fallback = fragment.as_deref().map(html_text).transpose()?;
    let text = text.or(fallback).ok_or(Error::InvalidDisclaimer)?;

    let Envelope::Clear { plain, html } = envelope else {
        return Ok(Outcome::Preserved);
    };
    if plain.is_none() && html.is_none() {
        return Err(Error::InvalidBody);
    }
    let mut remaining = max_bytes;
    for body in [plain.as_deref(), html.as_deref()].into_iter().flatten() {
        remaining = remaining.checked_sub(body.len()).ok_or(Error::Limit)?;
        if body.chars().any(invalid_text_char) {
            return Err(Error::InvalidBody);
        }
    }

    let mut pending = Vec::new();
    for (part, format) in [(plain, BodyFormat::PlainText), (html, BodyFormat::Html)] {
        let Some(body) = part else { continue };
        let content = match (format, fragment.as_deref()) {
            (BodyFormat::PlainText, _) => Cow::Borrowed(text.as_str()),
            (BodyFormat::Html, Some(html)) => Cow::Borrowed(html),
            (BodyFormat::Html, None) => Cow::Owned(escape(&text)),
        };
        let breaks = content.bytes().filter(|&b| b == b'\n').count();
        if content.len().checked_add(breaks).ok_or(Error::Limit)? > MAX_DISCLAIMER_BYTES {
            return Err(Error::Limit);
        }
        if let Some(mut block) = scope.insertion(body, rule.rule_id, format, &content)? {
            if format == BodyFormat::PlainText && !body.is_empty() {
                match rule.placement {
                    Placement::Prepend => block.push_str("\r\n"),
                    Placement::Append => block.insert_str(0, "\r\n"),
                }
            }
            remaining = remaining.checked_sub(block.len()).ok_or(Error::Limit)?;
            pending.push((body, block));
        }
    }
    if pending.is_empty() {
        return Ok(Outcome::AlreadyPresent);
    }
    for (body, block) in &mut pending {
        body.try_reserve_exact(block.len())
            .map_err(|_| Error::Limit)?;
    }
    for (body, block) in pending {
        match rule.placement {
            Placement::Prepend => body.insert_str(0, &block),
            Placement::Append => body.push_str(&block),
        }
    }
    Ok(Outcome::Inserted)
}

fn invalid_text_char(c: char) -> bool {
    (c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}')
}

fn normalize_lines(mut rest: &str, invalid: Error) -> Result<String, Error> {
    // Each CRLF shrinks by one byte, so no push can grow this allocation.
    let mut lf = String::new();
    lf.try_reserve_exact(rest.len()).map_err(|_| Error::Limit)?;
    while let Some((line, after)) = rest.split_once('\r') {
        rest = after.strip_prefix('\n').ok_or(invalid)?;
        lf.push_str(line);
        lf.push('\n');
    }
    lf.push_str(rest);
    Ok(lf)
}

fn validate(value: &str) -> Result<String, Error> {
    if value.len() > MAX_DISCLAIMER_BYTES {
        return Err(Error::Limit);
    }
    let value = normalize_lines(value, Error::InvalidDisclaimer)?;
    if value.trim().is_empty() || value.contains(PREFIX) || value.chars().any(invalid_text_char) {
        return Err(Error::InvalidDisclaimer);
    }
    Ok(value)
}

fn escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\n' => out.push_str("<br>"),
            _ => out.push(c),
        }
    }
    out
}

// A closed fragment grammar. No attributes, URLs, comments, raw text elements
// or implicit closing tags. Decode entities only into the plain alternative.
fn html_text(mut rest: &str) -> Result<String, Error> {
    let mut stack: Vec<String> = Vec::new();
    let mut text = String::new();
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('<') {
            let (tag, tail) = after.split_once('>').ok_or(Error::InvalidHtml)?;
            rest = tail;
            let tag = tag.to_ascii_lowercase();
            if matches!(tag.as_str(), "br" | "br/" | "br /") {
                text.push('\n');
                continue;
            }
            if let Some(name) = tag.strip_prefix('/') {
                if stack.pop().as_deref() != Some(name) {
                    return Err(Error::InvalidHtml);
                }
                if matches!(name, "p" | "div") && !text.ends_with('\n') {
                    text.push('\n');
                }
                continue;
            }
            match tag.as_str() {
                "p" | "div" if stack.last().is_none_or(|parent| parent == "div") => {
                    if !text.is_empty() && !text.ends_with('\n') {
                        text.push('\n');
                    }
                }
                "b" | "i" | "u" | "strong" | "em" | "span" => {}
                _ => return Err(Error::InvalidHtml),
            }
            if stack.len() >= MAX_DEPTH {
                return Err(Error::Limit);
            }
            stack.push(tag);
        } else if let Some(after) = rest.strip_prefix('&') {
            let (entity, tail) = after.split_once(';').ok_or(Error::InvalidHtml)?;
            rest = tail;
            text.push(match entity {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" | "#39" => '\'',
                "nbsp" => '\u{a0}',
                _ => return Err(Error::InvalidHtml),
            });
        } else {
            let end = rest.find(['<', '&']).unwrap_or(rest.len());
            let (chunk, tail) = rest.split_at_checked(end).ok_or(Error::InvalidHtml)?;
            text.push_str(chunk);
            rest = tail;
        }
    }
    if !stack.is_empty() || text.trim().is_empty() || text.contains(PREFIX) {
        return Err(Error::InvalidHtml);
    }
    Ok(text.trim().to_owned())
}

// RFC 2104 with a fixed 32-byte key, shorter than SHA-256's 64-byte block.
// The rules crate exposes sha2 but has no direct HMAC dependency.
fn hmac_sha256(key: &[u8; 32], fields: &[&[u8]]) -> String {
    let pad = |byte| {
        let mut block = [byte; 64];
        for (slot, k) in block.iter_mut().zip(key) {
            *slot ^= k;
        }
        block
    };
    let mut inner = Sha256::new().chain_update(pad(0x36));
    for field in fields {
        inner.update(field);
    }
    let digest = Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner.finalize())
        .finalize();
    format!("{digest:x}")
}

fn matches_tag(expected: &str, supplied: &str) -> bool {
    // Fixed-length lowercase hex. Accumulate differences across the whole tag.
    supplied.len() == expected.len()
        && supplied
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
}

// Read the fixed grammar v1:<positive rule ID>:<LF byte length>:<64 hex digits>.
// Require canonical decimals so alternate spellings cannot alias a rule.
fn parse_marker(after: &str) -> Result<(i64, usize, &str, &str), Error> {
    use Error::ConflictingMarker;
    let after = after
        .strip_prefix(PREFIX)
        .and_then(|s| s.strip_prefix("v1:"))
        .ok_or(ConflictingMarker)?;
    let (id, after) = after.split_once(':').ok_or(ConflictingMarker)?;
    let (length, after) = after.split_once(':').ok_or(ConflictingMarker)?;
    let id = id
        .parse::<i64>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == id)
        .ok_or(ConflictingMarker)?;
    let length = length
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=MAX_DISCLAIMER_BYTES).contains(n) && n.to_string() == length)
        .ok_or(ConflictingMarker)?;
    let (tag, after) = after.split_at_checked(64).ok_or(ConflictingMarker)?;
    Ok((id, length, tag, after))
}

impl MarkerScope<'_> {
    // Fixed-width metadata followed by a single variable-length field. Omit
    // placement so a retry at the opposite end cannot stack another copy.
    fn tag(&self, id: i64, format: BodyFormat, content: &str) -> String {
        let kind = match format {
            BodyFormat::PlainText => b'P',
            BodyFormat::Html => b'H',
        };
        hmac_sha256(
            self.key,
            &[
                b"setjoin-disclaimer:v1\0",
                &self.message_id,
                &id.to_be_bytes(),
                &[kind],
                content.as_bytes(),
            ],
        )
    }

    fn insertion(
        &self,
        body: &str,
        rule_id: i64,
        format: BodyFormat,
        content: &str,
    ) -> Result<Option<String>, Error> {
        use Error::ConflictingMarker;
        let (open, close, end) = match format {
            BodyFormat::PlainText => ("[", "]\n", ""),
            BodyFormat::Html => ("<!--", "--><div>", "</div>"),
        };
        // Normalize only the comparison view. The byte count frames multiline
        // content unambiguously even if another rule follows immediately.
        let normalized = if body.contains('\r') {
            Cow::Owned(normalize_lines(body, Error::InvalidBody)?)
        } else {
            Cow::Borrowed(body)
        };
        let mut seen = BTreeSet::new();
        for (offset, _) in normalized.match_indices(PREFIX) {
            if seen.len() >= MAX_MARKERS {
                return Err(Error::Limit);
            }
            let (before, after) = normalized
                .split_at_checked(offset)
                .ok_or(ConflictingMarker)?;
            let before = before.strip_suffix(open).ok_or(ConflictingMarker)?;
            let (id, length, tag, after) = parse_marker(after)?;
            let after = after.strip_prefix(close).ok_or(ConflictingMarker)?;
            let (payload, tail) = after.split_at_checked(length).ok_or(ConflictingMarker)?;
            if !seen.insert(id)
                || !tail.starts_with(end)
                || (format == BodyFormat::PlainText
                    && ((!before.is_empty() && !before.ends_with('\n'))
                        || (!tail.is_empty() && !tail.starts_with('\n'))))
                || !matches_tag(&self.tag(id, format, payload), tag)
                || (id == rule_id && payload != content)
            {
                return Err(ConflictingMarker);
            }
        }
        if seen.contains(&rule_id) {
            return Ok(None);
        }
        if seen.len() >= MAX_MARKERS {
            return Err(Error::Limit);
        }
        let tag = self.tag(rule_id, format, content);
        let len = content.len();
        let block = format!("{open}{PREFIX}v1:{rule_id}:{len}:{tag}{close}{content}{end}");
        Ok(Some(block.replace('\n', "\r\n")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Placement::{Append, Prepend};

    const SCOPE: MarkerScope<'static> = MarkerScope {
        key: &[11; 32],
        message_id: [7; 16],
    };
    const NOTICE: Disclaimer<'static> = Disclaimer {
        rule_id: 17,
        placement: Append,
        plain: Some("Notice"),
        html: None,
    };

    fn clear(plain: Option<&str>, html: Option<&str>) -> Envelope {
        Envelope::Clear {
            plain: plain.map(str::to_owned),
            html: html.map(str::to_owned),
        }
    }

    fn parts(message: &Envelope) -> (&str, &str) {
        let Envelope::Clear { plain, html } = message else {
            panic!("expected decoded alternatives")
        };
        (
            plain.as_deref().unwrap_or_default(),
            html.as_deref().unwrap_or_default(),
        )
    }

    fn insert(message: &mut Envelope, rule: Disclaimer<'_>) -> Result<Outcome, Error> {
        apply(message, rule, &SCOPE, MAX_BODY_BYTES)
    }

    #[test]
    fn wire_marker_matches_independent_hmac_sha256_fixture() {
        let mut message = clear(Some(""), None);
        assert_eq!(insert(&mut message, NOTICE), Ok(Outcome::Inserted));
        // HMAC-SHA256 over the versioned domain, 16 ID bytes, i64 BE, P and Notice.
        assert_eq!(
            parts(&message).0,
            concat!(
                "[setjoin-disclaimer:v1:17:6:",
                "753157fc76154207ebae8bc10894c5a7ab6c49a44170270e2bb404d35176ab2e",
                "]\r\nNotice"
            )
        );
        assert!(matches!(message, Envelope::Clear { html: None, .. }));
    }

    #[test]
    fn both_formats_survive_other_rules_placement_and_line_ending_changes() {
        for placement in [Append, Prepend] {
            let rule = Disclaimer {
                placement,
                plain: Some("条款\nSecond"),
                html: Some("<p>条款</p>\r\n<b>Second</b>"),
                ..NOTICE
            };
            let mut message = clear(Some("Body"), Some("<p>Body</p>"));
            assert_eq!(insert(&mut message, rule), Ok(Outcome::Inserted));
            let (plain, html) = parts(&message);
            match placement {
                Append => {
                    assert!(plain.starts_with("Body\r\n["));
                    assert!(html.starts_with("<p>Body</p><!--"));
                }
                Prepend => {
                    assert!(plain.ends_with("Second\r\nBody"));
                    assert!(html.ends_with("</div><p>Body</p>"));
                }
            }
            assert!(html.contains("<div><p>条款</p>\r\n<b>Second</b></div>"));
            let other = Disclaimer {
                rule_id: 170,
                ..rule
            };
            assert_eq!(insert(&mut message, other), Ok(Outcome::Inserted));
            let (plain, html) = parts(&message);
            let plain = plain.replace("\r\n", "\n");
            let html = html.replace("\r\n", "\n");
            let mut retry = clear(Some(&plain), Some(&html));
            for placement in [Append, Prepend] {
                assert_eq!(
                    insert(&mut retry, Disclaimer { placement, ..rule }),
                    Ok(Outcome::AlreadyPresent)
                );
                assert_eq!(parts(&retry), (plain.as_str(), html.as_str()));
            }
        }
    }

    #[test]
    fn comparison_normalizes_only_crlf_and_never_rewrites_the_source() {
        let original = "一\r\n\r\n二\n三\r\n";
        assert_eq!(
            normalize_lines(original, Error::InvalidBody).unwrap(),
            "一\n\n二\n三\n"
        );
        let mut message = clear(Some(original), None);
        assert_eq!(insert(&mut message, NOTICE), Ok(Outcome::Inserted));
        assert!(parts(&message).0.starts_with(original));
        let inserted = parts(&message).0.to_owned();
        assert_eq!(insert(&mut message, NOTICE), Ok(Outcome::AlreadyPresent));
        assert_eq!(parts(&message).0, inserted);
        for bad in [
            "a\r\nb\r",
            "a\r\r\nb",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{2066}b",
        ] {
            let mut message = clear(Some(bad), None);
            assert_eq!(insert(&mut message, NOTICE), Err(Error::InvalidBody));
            assert_eq!(parts(&message).0, bad);
        }
    }

    #[test]
    fn fallback_preserves_markup_only_in_html_and_repairs_missing_alternative() {
        let mut message = clear(Some(""), Some(""));
        let rich = Disclaimer {
            plain: None,
            html: Some("<DIV><p>A &amp; <em>B</em></p><p>C<br />D</p></DIV>"),
            ..NOTICE
        };
        assert_eq!(insert(&mut message, rich), Ok(Outcome::Inserted));
        let (plain, html) = parts(&message);
        assert!(plain.ends_with("]\r\nA & B\r\nC\r\nD"));
        assert!(html.ends_with("<DIV><p>A &amp; <em>B</em></p><p>C<br />D</p></DIV></div>"));
        let mut partial = clear(Some(plain), Some(""));
        assert_eq!(insert(&mut partial, rich), Ok(Outcome::Inserted));
        assert_eq!(parts(&partial), (plain, html));

        let mut message = clear(None, Some("<p>original</p>"));
        let text = Disclaimer {
            plain: Some("<&\"'>\nLine"),
            ..NOTICE
        };
        assert_eq!(insert(&mut message, text), Ok(Outcome::Inserted));
        assert!(parts(&message)
            .1
            .ends_with("<div>&lt;&amp;&quot;&#39;&gt;<br>Line</div>"));
        assert!(matches!(message, Envelope::Clear { plain: None, .. }));
    }

    #[test]
    fn invalid_html_never_falls_back_even_for_a_plain_only_message() {
        for html in [
            "<ScRiPt>alert(1)</sCrIpT>",
            "<b onClick=x>bad</b>",
            "<img src=x>",
            "<a href=\"javascript:x\">bad</a>",
            "<svg/>",
            "<!--x-->",
            "<style>x</style>",
            "<b>bad",
            "</p>",
            "<em>x</b>",
            "<i><u>x</i></u>",
            "<p><div>x</div></p>",
            "<p>x<p>y</p></p>",
            "<br></br>",
            "x<",
            "x &bogus;",
            "x &#0;",
            "<b>&nbsp;</b>",
        ] {
            let mut message = clear(Some("Body"), None);
            let rule = Disclaimer {
                html: Some(html),
                ..NOTICE
            };
            assert_eq!(
                insert(&mut message, rule),
                Err(Error::InvalidHtml),
                "{html}"
            );
            assert_eq!(parts(&message).0, "Body");
        }
        let deep = "<b>".repeat(MAX_DEPTH + 1);
        let rule = Disclaimer {
            html: Some(&deep),
            ..NOTICE
        };
        assert_eq!(insert(&mut clear(None, Some("")), rule), Err(Error::Limit));
    }

    #[test]
    fn conflicting_tags_payloads_and_scopes_never_suppress_or_stack() {
        let mut original = clear(Some(""), Some(""));
        assert_eq!(insert(&mut original, NOTICE), Ok(Outcome::Inserted));
        let (plain, html) = parts(&original);
        for bad in [
            plain.replace("753157", "053157"),
            plain.replace("Notice", "Edited"),
            plain.replace(":17:", ":18:"),
            plain.replace(":17:", ":017:"),
            plain.replace(":6:", ":5:"),
            plain.replace(":6:", ":1:").replace("Notice", "é"),
            plain.replace(":6:", ":18446744073709551616:"),
            plain.replace("ab2e]", "ab2é]"),
            format!("prefix{plain}"),
            format!("{plain}more"),
            format!("{plain}\n{plain}"),
            "[setjoin-disclaimer:17]\nNotice".into(),
            "[setjoin-disclaimer:v1:17:6:short]".into(),
        ] {
            let mut message = clear(Some(&bad), None);
            assert_eq!(insert(&mut message, NOTICE), Err(Error::ConflictingMarker));
            assert_eq!(parts(&message).0, bad);
        }
        for bad in [
            html.replace("Notice", "Edited"),
            html.replace("</div>", ""),
            format!("{html}{html}"),
            plain.replace('[', "<!--").replace("]\r\n", "--><div>") + "</div>",
        ] {
            let mut message = clear(Some("Body"), Some(&bad));
            assert_eq!(insert(&mut message, NOTICE), Err(Error::ConflictingMarker));
            assert_eq!(parts(&message), ("Body", bad.as_str()));
        }
        for scope in [
            MarkerScope {
                key: &[12; 32],
                ..SCOPE
            },
            MarkerScope {
                message_id: [8; 16],
                ..SCOPE
            },
        ] {
            assert_eq!(
                apply(&mut original, NOTICE, &scope, MAX_BODY_BYTES),
                Err(Error::ConflictingMarker)
            );
        }
        let changed = Disclaimer {
            plain: Some("Revised"),
            ..NOTICE
        };
        assert_eq!(
            insert(&mut original, changed),
            Err(Error::ConflictingMarker)
        );
    }

    #[test]
    fn exact_combined_octet_budget_includes_all_rendered_bytes() {
        let rule = Disclaimer {
            plain: Some("é\n<&>"),
            ..NOTICE
        };
        let mut first = clear(Some("您"), Some("👋"));
        assert_eq!(insert(&mut first, rule), Ok(Outcome::Inserted));
        let (plain, html) = parts(&first);
        let exact = plain.len() + html.len();
        let mut message = clear(Some("您"), Some("👋"));
        assert_eq!(
            apply(&mut message, rule, &SCOPE, exact - 1),
            Err(Error::Limit)
        );
        assert_eq!(parts(&message), ("您", "👋"));
        assert_eq!(
            apply(&mut message, rule, &SCOPE, exact),
            Ok(Outcome::Inserted)
        );
        assert_eq!(parts(&message), (plain, html));
        assert_eq!(
            apply(&mut message, rule, &SCOPE, exact),
            Ok(Outcome::AlreadyPresent)
        );
        assert_eq!(
            apply(&mut message, rule, &SCOPE, exact - 1),
            Err(Error::Limit)
        );
        assert_eq!(parts(&message), (plain, html));
    }

    #[test]
    fn crlf_expansion_counts_toward_the_variant_limit() {
        let exact = "a\n".repeat(MAX_DISCLAIMER_BYTES / 2);
        let rule = Disclaimer {
            plain: Some(&exact),
            ..NOTICE
        };
        let mut message = clear(Some("Body"), None);
        assert_eq!(insert(&mut message, rule), Err(Error::Limit));
        assert_eq!(parts(&message).0, "Body");
    }

    #[test]
    fn hard_caps_apply_to_source_rendered_text_and_marker_count() {
        let exact = "é".repeat(MAX_DISCLAIMER_BYTES / 2);
        let mut message = clear(Some(""), None);
        assert_eq!(
            insert(
                &mut message,
                Disclaimer {
                    plain: Some(&exact),
                    ..NOTICE
                }
            ),
            Ok(Outcome::Inserted)
        );
        for text in [exact + "!", "&".repeat(MAX_DISCLAIMER_BYTES)] {
            let rule = Disclaimer {
                plain: Some(&text),
                ..NOTICE
            };
            assert_eq!(insert(&mut clear(None, Some("")), rule), Err(Error::Limit));
        }
        let mut message = clear(Some(""), None);
        for rule_id in 1..=MAX_MARKERS as i64 {
            assert_eq!(
                insert(&mut message, Disclaimer { rule_id, ..NOTICE }),
                Ok(Outcome::Inserted)
            );
        }
        assert_eq!(insert(&mut message, NOTICE), Ok(Outcome::AlreadyPresent));
        assert_eq!(
            insert(
                &mut message,
                Disclaimer {
                    rule_id: 99,
                    ..NOTICE
                }
            ),
            Err(Error::Limit)
        );
    }

    fn assert_invalid_policy_rejected(message: &mut Envelope) {
        for plain in [
            None,
            Some(" "),
            Some("X\0"),
            Some("x\rY"),
            Some("\u{202e}x"),
            Some("x\u{2028}y"),
            Some("x\u{2029}y"),
            Some("[setjoin-disclaimer:1]"),
        ] {
            assert_eq!(
                insert(message, Disclaimer { plain, ..NOTICE }),
                Err(Error::InvalidDisclaimer)
            );
        }
        for scope in [
            MarkerScope {
                key: &[0; 32],
                ..SCOPE
            },
            MarkerScope {
                message_id: [0; 16],
                ..SCOPE
            },
        ] {
            assert_eq!(
                apply(message, NOTICE, &scope, MAX_BODY_BYTES),
                Err(Error::InvalidScope)
            );
        }
        for budget in [0, usize::MAX] {
            assert_eq!(apply(message, NOTICE, &SCOPE, budget), Err(Error::Limit));
        }
        assert_eq!(
            insert(
                message,
                Disclaimer {
                    rule_id: 0,
                    ..NOTICE
                }
            ),
            Err(Error::InvalidRule)
        );
        let invalid_html = Disclaimer {
            html: Some("<b>"),
            ..NOTICE
        };
        assert_eq!(insert(message, invalid_html), Err(Error::InvalidHtml));
    }

    #[test]
    fn invalid_inputs_fail_closed() {
        let mut message = clear(Some("Body"), None);
        assert_invalid_policy_rejected(&mut message);
        assert_eq!(parts(&message).0, "Body");
        for mut bad in [
            clear(None, None),
            clear(Some("\0"), None),
            clear(None, Some("x\ry")),
        ] {
            assert_eq!(insert(&mut bad, NOTICE), Err(Error::InvalidBody));
        }
    }

    #[test]
    fn opaque_protected_envelopes_are_preserved_byte_for_byte() {
        let wire = b"\xff\0\r\n[setjoin-disclaimer:17]\r\n";
        for mut message in [
            Envelope::Signed(wire.to_vec()),
            Envelope::Encrypted(wire.to_vec()),
        ] {
            assert_invalid_policy_rejected(&mut message);
            assert_eq!(
                apply(&mut message, NOTICE, &SCOPE, 1),
                Ok(Outcome::Preserved)
            );
            match message {
                Envelope::Signed(bytes) | Envelope::Encrypted(bytes) => assert_eq!(bytes, wire),
                Envelope::Clear { .. } => panic!("protection lost"),
            }
        }
    }
}
