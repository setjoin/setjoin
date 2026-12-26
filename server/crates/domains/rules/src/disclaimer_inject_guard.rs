//! Offline application of one authorized transport rule. The MIME owner supplies
//! trusted delivery identity and protection evidence for the whole message,
//! including enclosing parts. Never infer either from a sender's retry marker.
//! Serialize and check wire limits separately, then sign after all edits.
#![forbid(unsafe_code)]

use crate::disclaimer_idempotence::{self as marker, Disclaimer, Envelope, MarkerScope};
pub use crate::disclaimer_idempotence::{MAX_BODY_BYTES, MAX_DISCLAIMER_BYTES};
pub use crate::mailflow_loop_depth_guard::{Scope, Trigger};
pub use crate::transport_actions::Placement;
use sha2::{digest::CtOutput, Sha256};

/// Resolve independently of the rule and message. Use a dedicated random key
/// unique to this tenant, stable across passes for the same delivery.
pub struct Tenant<'a> {
    pub tenant_id: i64,
    pub marker_key: &'a [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fallback {
    Reject,
    Ignore,
    Wrap,
}

#[derive(Clone, Copy)]
pub struct Rule<'a> {
    pub trigger: Trigger,
    /// Expanded text only. Even apparent HTML is literal notice content.
    pub text: &'a str,
    pub placement: Placement,
    pub fallback: Fallback,
    /// Inclusive total of decoded parts, markers, separators and any attachment.
    pub max_body_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protection {
    /// Includes detached multipart/signed and opaque signed data.
    SmimeSigned,
    SmimeEncrypted,
    DkimPreserve,
    Unsupported,
}

pub struct Message<'a> {
    pub scope: Scope,
    pub body: Body<'a>,
}

#[derive(Eq, PartialEq)]
pub enum Body<'a> {
    /// Only for verified editable UTF-8 alternatives. HTML must be a complete
    /// body fragment with a safe text insertion boundary at each end.
    Clear {
        plain: Option<String>,
        html: Option<String>,
    },
    /// Complete original wire bytes, including headers.
    Protected {
        reason: Protection,
        original: &'a [u8],
    },
    /// Preserve this shape on retry. Serialize as multipart/mixed with a
    /// text/plain notice and the untouched original as message/rfc822.
    Wrapped {
        reason: Protection,
        notice: String,
        original: &'a [u8],
    },
    Unknown,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Inserted,
    AlreadyPresent,
    Wrapped(Protection),
    Ignored(Protection),
}

/// Closed diagnostics only. A denial must stop the proposed delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidPolicy,
    InvalidBody,
    UnknownProtection,
    ConflictingMarker,
    Limit,
    Capacity,
    Rejected(Protection),
}

fn forbidden(c: char) -> bool {
    (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
        )
}

// The marker codec accepts LF and CRLF. Replace isolated CR with LF in its
// view only, keeping every byte offset valid for the original alternative.
fn comparison_view(text: &str) -> Result<String, Denial> {
    let mut view = String::new();
    view.try_reserve_exact(text.len())
        .map_err(|_| Denial::Capacity)?;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' && chars.peek() != Some(&'\n') {
            view.push('\n');
        } else {
            view.push(c);
        }
    }
    Ok(view)
}

/// Check all alternatives before changing any bytes. Protection fallback is
/// never a way around invalid configuration, marker conflicts or size limits.
pub fn apply(
    tenant: &Tenant<'_>,
    message: &mut Message<'_>,
    rule: Rule<'_>,
) -> Result<Outcome, Denial> {
    if tenant.tenant_id <= 0
        || message.scope.tenant_id != tenant.tenant_id
        || rule.trigger.tenant_id != tenant.tenant_id
        || message.scope.message_id == [0; 16]
        || CtOutput::<Sha256>::new((*tenant.marker_key).into()) == CtOutput::new([0; 32].into())
    {
        return Err(Denial::InvalidScope);
    }
    if rule.trigger.rule_id <= 0 || !(1..=MAX_BODY_BYTES).contains(&rule.max_body_bytes) {
        return Err(Denial::InvalidPolicy);
    }
    if rule.text.len() > MAX_DISCLAIMER_BYTES {
        return Err(Denial::Limit);
    }
    if rule.text.trim().is_empty()
        || rule.text.contains("setjoin-disclaimer:")
        || rule.text.chars().any(forbidden)
    {
        return Err(Denial::InvalidPolicy);
    }
    let text = comparison_view(rule.text)?;
    let crlf = text.bytes().filter(|&b| b == b'\r').count();
    let lf = text.bytes().filter(|&b| b == b'\n').count();
    if text
        .len()
        .checked_add(lf.saturating_sub(crlf))
        .is_none_or(|n| n > MAX_DISCLAIMER_BYTES)
    {
        return Err(Denial::Limit);
    }
    let disclaimer = Disclaimer {
        rule_id: rule.trigger.rule_id,
        placement: rule.placement,
        plain: Some(&text),
        html: None,
    };
    let scope = MarkerScope {
        key: tenant.marker_key,
        message_id: message.scope.message_id,
    };
    let budget = |original: &[u8]| {
        if original.is_empty() {
            return Err(Denial::InvalidBody);
        }
        rule.max_body_bytes
            .checked_sub(original.len())
            .ok_or(Denial::Limit)
    };
    match &mut message.body {
        Body::Unknown => Err(Denial::UnknownProtection),
        Body::Clear { plain, html } => edit(
            plain.as_mut(),
            html.as_mut(),
            disclaimer,
            &scope,
            rule.max_body_bytes,
        ),
        Body::Wrapped {
            reason,
            notice,
            original,
        } => {
            let remaining = budget(original)?;
            // Authenticate existing markers and charge the proposed edit
            // without publishing it when policy forbids changing the notice.
            if rule.fallback != Fallback::Wrap {
                stage(Some(notice), None, disclaimer, &scope, remaining)?;
            }
            match rule.fallback {
                Fallback::Reject => Err(Denial::Rejected(*reason)),
                Fallback::Ignore => Ok(Outcome::Ignored(*reason)),
                Fallback::Wrap => edit(Some(notice), None, disclaimer, &scope, remaining),
            }
        }
        Body::Protected { reason, original } => {
            let remaining = budget(original)?;
            match rule.fallback {
                Fallback::Reject => Err(Denial::Rejected(*reason)),
                Fallback::Ignore => Ok(Outcome::Ignored(*reason)),
                Fallback::Wrap => {
                    let mut notice = String::new();
                    let outcome = edit(Some(&mut notice), None, disclaimer, &scope, remaining)?;
                    if outcome != Outcome::Inserted {
                        return Err(Denial::InvalidBody);
                    }
                    let reason = *reason;
                    message.body = Body::Wrapped {
                        reason,
                        notice,
                        original,
                    };
                    Ok(Outcome::Wrapped(reason))
                }
            }
        }
    }
}

fn stage(
    plain: Option<&str>,
    html: Option<&str>,
    disclaimer: Disclaimer<'_>,
    scope: &MarkerScope<'_>,
    budget: usize,
) -> Result<Option<Envelope>, Denial> {
    let mut remaining = budget;
    for part in [plain, html].into_iter().flatten() {
        remaining = remaining.checked_sub(part.len()).ok_or(Denial::Limit)?;
        if part.chars().any(forbidden) {
            return Err(Denial::InvalidBody);
        }
    }
    let mut staged = Envelope::Clear {
        plain: plain.map(comparison_view).transpose()?,
        html: html.map(comparison_view).transpose()?,
    };
    // The shared codec authenticates every block, escapes the plain notice
    // for HTML and charges the rendered sizes, including CRLF expansion.
    match marker::apply(&mut staged, disclaimer, scope, budget) {
        Ok(marker::Outcome::AlreadyPresent) => Ok(None),
        Ok(marker::Outcome::Inserted) => Ok(Some(staged)),
        Ok(marker::Outcome::Preserved) | Err(marker::Error::InvalidBody) => {
            Err(Denial::InvalidBody)
        }
        Err(marker::Error::Limit) => Err(Denial::Limit),
        Err(marker::Error::ConflictingMarker) => Err(Denial::ConflictingMarker),
        Err(marker::Error::InvalidScope) => Err(Denial::InvalidScope),
        Err(_) => Err(Denial::InvalidPolicy),
    }
}

fn edit(
    plain: Option<&mut String>,
    html: Option<&mut String>,
    disclaimer: Disclaimer<'_>,
    scope: &MarkerScope<'_>,
    budget: usize,
) -> Result<Outcome, Denial> {
    let Some(staged) = stage(
        plain.as_deref().map(String::as_str),
        html.as_deref().map(String::as_str),
        disclaimer,
        scope,
        budget,
    )?
    else {
        return Ok(Outcome::AlreadyPresent);
    };
    let Envelope::Clear {
        plain: new_plain,
        html: new_html,
    } = staged
    else {
        return Err(Denial::InvalidBody);
    };
    // Publish only the new edge blocks, never the normalized comparison view.
    let pending = [
        insertion(plain, new_plain.as_deref(), disclaimer.placement)?,
        insertion(html, new_html.as_deref(), disclaimer.placement)?,
    ];
    for (source, block) in pending.into_iter().flatten() {
        match disclaimer.placement {
            Placement::Prepend => source.insert_str(0, block),
            Placement::Append => source.push_str(block),
        }
    }
    Ok(Outcome::Inserted)
}

fn insertion<'a, 'b>(
    source: Option<&'a mut String>,
    rendered: Option<&'b str>,
    placement: Placement,
) -> Result<Option<(&'a mut String, &'b str)>, Denial> {
    let (source, rendered) = match (source, rendered) {
        (None, None) => return Ok(None),
        (Some(source), Some(rendered)) => (source, rendered),
        _ => return Err(Denial::InvalidBody),
    };
    let added = rendered
        .len()
        .checked_sub(source.len())
        .ok_or(Denial::Limit)?;
    let block = match placement {
        Placement::Prepend => rendered.get(..added),
        Placement::Append => rendered.get(source.len()..),
    }
    .ok_or(Denial::InvalidBody)?;
    source
        .try_reserve_exact(added)
        .map_err(|_| Denial::Capacity)?;
    Ok(Some((source, block)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Placement::{Append, Prepend};

    const TENANT: Tenant<'static> = Tenant {
        tenant_id: 7,
        marker_key: &[9; 32],
    };
    const SCOPE: Scope = Scope {
        tenant_id: 7,
        message_id: [1; 16],
    };
    const RULE: Rule<'static> = Rule {
        trigger: Trigger {
            tenant_id: 7,
            rule_id: 42,
        },
        text: "Notice",
        placement: Append,
        fallback: Fallback::Reject,
        max_body_bytes: MAX_BODY_BYTES,
    };
    const WIRE: &[u8] = b"Signed: \xff\r\n\r\n\0[setjoin-disclaimer:42]\r\nNotice";

    fn clear(plain: &str, html: &str) -> Message<'static> {
        Message {
            scope: SCOPE,
            body: Body::Clear {
                plain: Some(plain.into()),
                html: Some(html.into()),
            },
        }
    }

    fn parts<'a>(message: &'a Message<'_>) -> (&'a str, &'a str) {
        let Body::Clear {
            plain: Some(plain),
            html: Some(html),
        } = &message.body
        else {
            panic!("expected both alternatives")
        };
        (plain, html)
    }

    fn protected(reason: Protection) -> Message<'static> {
        Message {
            scope: SCOPE,
            body: Body::Protected {
                reason,
                original: WIRE,
            },
        }
    }

    #[test]
    fn tenant_and_delivery_scope_precede_policy_and_body_checks() {
        let mut message = clear("\0", "private");
        let invalid = Rule {
            max_body_bytes: 0,
            ..RULE
        };
        for tenant in [
            Tenant {
                tenant_id: 8,
                ..TENANT
            },
            Tenant {
                marker_key: &[0; 32],
                ..TENANT
            },
        ] {
            assert_eq!(
                apply(&tenant, &mut message, invalid),
                Err(Denial::InvalidScope)
            );
        }
        let mut foreign = invalid;
        foreign.trigger.tenant_id = 8;
        assert_eq!(
            apply(&TENANT, &mut message, foreign),
            Err(Denial::InvalidScope)
        );
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                message_id: [0; 16],
                ..SCOPE
            },
        ] {
            message.scope = scope;
            assert_eq!(
                apply(&TENANT, &mut message, invalid),
                Err(Denial::InvalidScope)
            );
        }
        assert_eq!(parts(&message), ("\0", "private"));
    }

    #[test]
    fn escapes_only_the_notice_and_preserves_original_line_endings() {
        let plain = "one\rtwo\tthree\r\n";
        let html = "<p>one\rtwo &amp; three</p>";
        let text = "<script>\"&'</script>\r<iframe onload='x'>\n\t<img onerror=x>\r\n完";
        let escaped = concat!(
            "<div>&lt;script&gt;&quot;&amp;&#39;&lt;/script&gt;<br>",
            "&lt;iframe onload=&#39;x&#39;&gt;<br>\t&lt;img onerror=x&gt;<br>完</div>"
        );
        for placement in [Append, Prepend] {
            let mut message = clear(plain, html);
            let rule = Rule {
                placement,
                text,
                ..RULE
            };
            assert_eq!(apply(&TENANT, &mut message, rule), Ok(Outcome::Inserted));
            let (p, h) = parts(&message);
            assert!(p.contains(
                "<script>\"&'</script>\r\n<iframe onload='x'>\r\n\t<img onerror=x>\r\n完"
            ));
            assert!(h.contains(escaped));
            match placement {
                Append => assert!(p.starts_with(plain) && h.starts_with(html)),
                Prepend => assert!(p.ends_with(plain) && h.ends_with(html)),
            }
            let before = clear(p, h);
            for placement in [Prepend, Append] {
                assert_eq!(
                    apply(&TENANT, &mut message, Rule { placement, ..rule }),
                    Ok(Outcome::AlreadyPresent)
                );
                assert!(message.body == before.body);
            }
        }
    }

    #[test]
    fn conflicting_or_replayed_markers_never_suppress_insertion_or_publish_partial_edits() {
        let mut stamped = clear("a", "b");
        assert_eq!(apply(&TENANT, &mut stamped, RULE), Ok(Outcome::Inserted));
        let (plain, html) = parts(&stamped);
        for bad in [
            "<!--setjoin-disclaimer:42--><div>Notice</div>".into(),
            html.replace("Notice", "Edited"),
            format!("{html}{html}"),
        ] {
            let mut message = clear("unstamped", &bad);
            assert_eq!(
                apply(&TENANT, &mut message, RULE),
                Err(Denial::ConflictingMarker)
            );
            assert_eq!(parts(&message), ("unstamped", bad.as_str()));
        }
        let mut replay = clear(plain, html);
        replay.scope.message_id = [2; 16];
        assert_eq!(
            apply(&TENANT, &mut replay, RULE),
            Err(Denial::ConflictingMarker)
        );
        replay.scope = SCOPE;
        let other_key = Tenant {
            marker_key: &[3; 32],
            ..TENANT
        };
        assert_eq!(
            apply(&other_key, &mut replay, RULE),
            Err(Denial::ConflictingMarker)
        );
        assert!(replay.body == stamped.body);

        let mut partial = clear(plain, "b");
        assert_eq!(apply(&TENANT, &mut partial, RULE), Ok(Outcome::Inserted));
        assert!(partial.body == stamped.body);
    }

    #[test]
    fn protected_mail_requires_explicit_fallback_and_never_nests_wrappers() {
        for reason in [
            Protection::SmimeSigned,
            Protection::SmimeEncrypted,
            Protection::DkimPreserve,
            Protection::Unsupported,
        ] {
            let mut message = protected(reason);
            assert_eq!(
                apply(&TENANT, &mut message, RULE),
                Err(Denial::Rejected(reason))
            );
            assert!(message.body == protected(reason).body);
            let ignore = Rule {
                fallback: Fallback::Ignore,
                ..RULE
            };
            assert_eq!(
                apply(&TENANT, &mut message, ignore),
                Ok(Outcome::Ignored(reason))
            );
            assert!(message.body == protected(reason).body);
            let wrap = Rule {
                fallback: Fallback::Wrap,
                ..RULE
            };
            assert_eq!(
                apply(&TENANT, &mut message, wrap),
                Ok(Outcome::Wrapped(reason))
            );
            let Body::Wrapped {
                notice, original, ..
            } = &message.body
            else {
                panic!("expected wrapper")
            };
            assert_eq!(*original, WIRE);
            assert!(notice.ends_with("\r\nNotice"));
            let exact = WIRE.len() + notice.len();
            let once = notice.clone();
            let retry = Rule {
                max_body_bytes: exact,
                placement: Prepend,
                ..wrap
            };
            assert_eq!(
                apply(&TENANT, &mut message, retry),
                Ok(Outcome::AlreadyPresent)
            );
            assert!(
                message.body
                    == Body::Wrapped {
                        reason,
                        notice: once,
                        original: WIRE
                    }
            );
            let mut fresh = protected(reason);
            let short = Rule {
                max_body_bytes: exact - 1,
                ..wrap
            };
            assert_eq!(apply(&TENANT, &mut fresh, short), Err(Denial::Limit));
            assert!(fresh.body == protected(reason).body);
            let mut another = wrap;
            another.trigger.rule_id = 43;
            assert_eq!(apply(&TENANT, &mut message, another), Ok(Outcome::Inserted));
            assert_eq!(
                apply(&TENANT, &mut message, wrap),
                Ok(Outcome::AlreadyPresent)
            );
            assert!(
                matches!(message.body, Body::Wrapped { original, notice, .. }
                if original == WIRE && notice.matches("Notice").count() == 2)
            );
        }
    }

    #[test]
    fn wrapped_notice_is_validated_before_applying_the_current_fallback() {
        let reason = Protection::SmimeEncrypted;
        let wrapped = |notice: &str| Body::Wrapped {
            reason,
            notice: notice.into(),
            original: WIRE,
        };
        for fallback in [Fallback::Reject, Fallback::Ignore, Fallback::Wrap] {
            let rule = Rule { fallback, ..RULE };
            let mut message = Message {
                scope: SCOPE,
                body: wrapped("first"),
            };
            let result = apply(&TENANT, &mut message, rule);
            match fallback {
                Fallback::Reject => assert_eq!(result, Err(Denial::Rejected(reason))),
                Fallback::Ignore => assert_eq!(result, Ok(Outcome::Ignored(reason))),
                Fallback::Wrap => {
                    assert_eq!(result, Ok(Outcome::Inserted));
                    assert_eq!(
                        apply(&TENANT, &mut message, rule),
                        Ok(Outcome::AlreadyPresent)
                    );
                }
            }
            if fallback != Fallback::Wrap {
                assert!(message.body == wrapped("first"));
            }
            for (notice, limit, error) in [
                ("bad\u{200b}", MAX_BODY_BYTES, Denial::InvalidBody),
                (
                    "[setjoin-disclaimer:42]",
                    MAX_BODY_BYTES,
                    Denial::ConflictingMarker,
                ),
                ("first", WIRE.len() + 4, Denial::Limit),
                ("first", WIRE.len() + 5, Denial::Limit),
            ] {
                message.body = wrapped(notice);
                let limited = Rule {
                    max_body_bytes: limit,
                    ..rule
                };
                assert_eq!(apply(&TENANT, &mut message, limited), Err(error));
                assert!(message.body == wrapped(notice));
            }
            message.body = Body::Wrapped {
                reason,
                notice: "first".into(),
                original: &[],
            };
            assert_eq!(apply(&TENANT, &mut message, rule), Err(Denial::InvalidBody));
        }
    }

    #[test]
    fn protected_fallback_checks_crlf_expansion_before_dispatch() {
        let text = "a\n".repeat(MAX_DISCLAIMER_BYTES / 2);
        let mut message = protected(Protection::DkimPreserve);
        for fallback in [Fallback::Ignore, Fallback::Reject] {
            let rule = Rule {
                text: &text,
                fallback,
                ..RULE
            };
            assert_eq!(apply(&TENANT, &mut message, rule), Err(Denial::Limit));
        }
    }

    #[test]
    fn limits_include_utf8_escaping_markers_and_both_alternatives() {
        let mut stamped = clear("一", "二");
        let rule = Rule {
            text: "&\n三",
            ..RULE
        };
        assert_eq!(apply(&TENANT, &mut stamped, rule), Ok(Outcome::Inserted));
        let (p, h) = parts(&stamped);
        let exact = p.len() + h.len();
        let mut message = clear("一", "二");
        for max_body_bytes in [1, exact - 1] {
            let short = Rule {
                max_body_bytes,
                ..rule
            };
            assert_eq!(apply(&TENANT, &mut message, short), Err(Denial::Limit));
            assert_eq!(parts(&message), ("一", "二"));
        }
        for text in [
            "é".repeat(MAX_DISCLAIMER_BYTES / 2 + 1),
            "&".repeat(MAX_DISCLAIMER_BYTES),
        ] {
            let large = Rule {
                text: &text,
                ..rule
            };
            assert_eq!(apply(&TENANT, &mut message, large), Err(Denial::Limit));
            assert_eq!(parts(&message), ("一", "二"));
        }
        let fit = Rule {
            max_body_bytes: exact,
            ..rule
        };
        assert_eq!(apply(&TENANT, &mut message, fit), Ok(Outcome::Inserted));
        assert_eq!(
            apply(&TENANT, &mut message, fit),
            Ok(Outcome::AlreadyPresent)
        );
        assert!(message.body == stamped.body);
    }

    #[test]
    fn no_policy_bypass_or_content_in_denials() {
        let ignore = Rule {
            fallback: Fallback::Ignore,
            ..RULE
        };
        let mut message = protected(Protection::DkimPreserve);
        for max_body_bytes in [0, MAX_BODY_BYTES + 1, usize::MAX] {
            let invalid = Rule {
                max_body_bytes,
                ..ignore
            };
            assert_eq!(
                apply(&TENANT, &mut message, invalid),
                Err(Denial::InvalidPolicy)
            );
        }
        for text in ["", " \t\r\n", "forged setjoin-disclaimer:"] {
            let invalid = Rule { text, ..ignore };
            assert_eq!(
                apply(&TENANT, &mut message, invalid),
                Err(Denial::InvalidPolicy)
            );
        }
        for c in [
            '\0',
            '\u{b}',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0061}',
        ] {
            let private = format!("private@example.invalid{c}");
            let invalid = Rule {
                text: &private,
                ..ignore
            };
            let result = apply(&TENANT, &mut message, invalid);
            assert_eq!(format!("{result:?}"), "Err(InvalidPolicy)");
            for mut bad in [clear(&private, ""), clear("", &private)] {
                assert_eq!(apply(&TENANT, &mut bad, RULE), Err(Denial::InvalidBody));
            }
        }
        assert!(message.body == protected(Protection::DkimPreserve).body);
        message.body = Body::Unknown;
        assert_eq!(
            apply(&TENANT, &mut message, ignore),
            Err(Denial::UnknownProtection)
        );
    }

    #[test]
    fn crlf_disclaimer_is_not_double_counted() {
        let crlf_ok = "a\r\n".repeat(5461);
        let mut msg = Message {
            scope: SCOPE,
            body: Body::Clear {
                plain: Some("Body".into()),
                html: None,
            },
        };
        let ok_rule = Rule {
            text: &crlf_ok,
            ..RULE
        };
        assert_eq!(apply(&TENANT, &mut msg, ok_rule), Ok(Outcome::Inserted));

        let ignore = Rule {
            fallback: Fallback::Ignore,
            ..RULE
        };
        let mut protected_ok = protected(Protection::DkimPreserve);
        assert_eq!(
            apply(
                &TENANT,
                &mut protected_ok,
                Rule {
                    text: &crlf_ok,
                    ..ignore
                }
            ),
            Ok(Outcome::Ignored(Protection::DkimPreserve))
        );
        for expanded_too_big in [
            "a\n".repeat(MAX_DISCLAIMER_BYTES / 2),
            "a\r".repeat(MAX_DISCLAIMER_BYTES / 2),
        ] {
            let mut protected_msg = protected(Protection::DkimPreserve);
            let bad = Rule {
                text: &expanded_too_big,
                ..ignore
            };
            assert_eq!(apply(&TENANT, &mut protected_msg, bad), Err(Denial::Limit));
        }
    }
}
