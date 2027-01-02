//! RFC 3834 loop checks for one authorized transport delivery. Evaluate the
//! original evidence before any header edits. Headers can only veto a reply.
//! The caller still owns sender verification, recipient policy and throttling.
//!
//! A supplied Return-Path must match the envelope. From and Sender each
//! admit one ASCII mailbox with an optional simple display name. System
//! mailbox checks include plus tags. As in the SMTP loop breaker, honor
//! Precedence `auto_reply` and Exchange `AutoReply` as well as OOF.
#![forbid(unsafe_code)]

use crate::header_stamp_guard::{MAX_HEADERS, MAX_HEADER_BYTES, MAX_LINE_BYTES};
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy};

/// Content-free diagnostics. Never retain a mailbox or header in a verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    InvalidScope,
    InvalidSender,
    InvalidHeaders,
    NullReversePath,
    SystemSender,
    AutoSubmitted,
    BulkPrecedence,
    MailingList,
    ResponseSuppressed,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Allow,
    Suppress(Reason),
}

/// Supply the trusted SMTP reverse-path (bare mailbox, angle path, empty or
/// `<>`) and the complete unfolded header block, preserving duplicates.
/// Never substitute From or Return-Path for missing envelope evidence.
pub fn evaluate(tenant_id: i64, reverse_path: &str, headers: &[(&str, &str)]) -> Verdict {
    match check(tenant_id, reverse_path, headers) {
        Ok(()) => Verdict::Allow,
        Err(reason) => Verdict::Suppress(reason),
    }
}

fn check(tenant_id: i64, reverse_path: &str, headers: &[(&str, &str)]) -> Result<(), Reason> {
    if tenant_id <= 0 {
        return Err(Reason::InvalidScope);
    }
    if headers.len() > MAX_HEADERS {
        return Err(Reason::InvalidHeaders);
    }
    if reverse_path.len() > 256 {
        return Err(Reason::InvalidSender);
    }
    let sender = angle_path(reverse_path).unwrap_or(reverse_path);
    if sender.is_empty() {
        return Err(Reason::NullReversePath);
    }
    check_mailbox(tenant_id, sender)?;

    let mut remaining = MAX_HEADER_BYTES;
    let mut seen_path = false;
    let mut seen_auto = false;
    let mut seen_from = false;
    let mut seen_sender = false;
    for &(name, value) in headers {
        // Include ": " in the line limit and CRLF in the block limit.
        let line = name
            .len()
            .checked_add(2)
            .and_then(|n| n.checked_add(value.len()))
            .filter(|&n| n <= MAX_LINE_BYTES)
            .ok_or(Reason::InvalidHeaders)?;
        remaining = remaining
            .checked_sub(line)
            .and_then(|n| n.checked_sub(2))
            .ok_or(Reason::InvalidHeaders)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
            || value.chars().any(forbidden)
        {
            return Err(Reason::InvalidHeaders);
        }

        let value = trim_wsp(value);
        if name
            .get(.."List-".len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("List-"))
        {
            return Err(Reason::MailingList);
        }
        if name.eq_ignore_ascii_case("Return-Path") {
            let path = angle_path(value).ok_or(Reason::InvalidHeaders)?;
            if trim_wsp(path).is_empty() {
                return Err(Reason::NullReversePath);
            }
            if seen_path || !path.eq_ignore_ascii_case(sender) {
                return Err(Reason::InvalidHeaders);
            }
            seen_path = true;
        } else if name.eq_ignore_ascii_case("Auto-Submitted") {
            if seen_auto || !manual_submission(value) {
                return Err(Reason::AutoSubmitted);
            }
            seen_auto = true;
        } else if name.eq_ignore_ascii_case("Precedence") {
            check_tokens(
                value,
                &["bulk", "junk", "list", "auto_reply"],
                Reason::BulkPrecedence,
            )?;
        } else if name.eq_ignore_ascii_case("X-Auto-Response-Suppress") {
            check_tokens(
                value,
                &["All", "OOF", "AutoReply"],
                Reason::ResponseSuppressed,
            )?;
        } else if name.eq_ignore_ascii_case("From") || name.eq_ignore_ascii_case("Sender") {
            let seen = if name.eq_ignore_ascii_case("From") {
                &mut seen_from
            } else {
                &mut seen_sender
            };
            if *seen {
                return Err(Reason::InvalidHeaders);
            }
            *seen = true;
            check_mailbox(tenant_id, header_mailbox(value)?)?;
        }
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    (c.is_control() && c != '\t')
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            | '\u{e0000}'..='\u{e007f}')
}

fn trim_wsp(value: &str) -> &str {
    value.trim_matches([' ', '\t'])
}

fn angle_path(value: &str) -> Option<&str> {
    value.strip_prefix('<')?.strip_suffix('>')
}

// Accept a single bare mailbox or a simple display name and angle address.
// Never select one address from an ambiguous author list.
fn header_mailbox(value: &str) -> Result<&str, Reason> {
    let Some((display, rest)) = value.split_once('<') else {
        return Ok(value);
    };
    let display = trim_wsp(display);
    if !simple_quoted(display) && display.contains(['@', '>', ',', ':', ';', '(', ')', '\\', '"']) {
        return Err(Reason::InvalidHeaders);
    }
    rest.strip_suffix('>').ok_or(Reason::InvalidHeaders)
}

fn check_mailbox(tenant_id: i64, address: &str) -> Result<(), Reason> {
    if address.len() > 254 {
        return Err(Reason::InvalidSender);
    }
    let (local, domain) = address.split_once('@').ok_or(Reason::InvalidSender)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
        })
    {
        return Err(Reason::InvalidSender);
    }
    // The rules DNS validator rejects numeric hosts and checks A-labels with
    // the same special-host parser as url::Host::parse through authz.
    DomainPolicy::new(tenant_id, &[DomainRule::Exact(domain)], &[], &[])
        .map_err(|_| Reason::InvalidSender)?;
    let base = local.split_once('+').map_or(local, |(base, _)| base);
    if base.eq_ignore_ascii_case("postmaster") || base.eq_ignore_ascii_case("mailer-daemon") {
        return Err(Reason::SystemSender);
    }
    Ok(())
}

fn simple_quoted(value: &str) -> bool {
    value
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .is_some_and(|s| !s.contains(['"', '\\']))
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
}

// RFC 3834 allows parameters after the keyword. Accept simple MIME parameters
// only, so a malformed suffix cannot hide a second submission keyword.
pub(crate) fn manual_submission(value: &str) -> bool {
    let mut parts = value.split(';').map(trim_wsp);
    parts
        .next()
        .is_some_and(|word| word.eq_ignore_ascii_case("no"))
        && parts.all(|part| {
            part.split_once('=').is_some_and(|(key, value)| {
                let value = trim_wsp(value);
                token(trim_wsp(key)) && (token(value) || simple_quoted(value))
            })
        })
}

fn check_tokens(value: &str, vetoes: &[&str], reason: Reason) -> Result<(), Reason> {
    for word in value.split(',').map(trim_wsp) {
        if !token(word) {
            return Err(Reason::InvalidHeaders);
        }
        if vetoes.iter().any(|veto| word.eq_ignore_ascii_case(veto)) {
            return Err(reason);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Reason::*;
    use Verdict::{Allow, Suppress};

    const SENDER: &str = "person@example.test";
    const PATH: (&str, &str) = ("Return-Path", "\t<PeRSoN@EXAMPLE.test> ");

    fn assess(headers: &[(&str, &str)]) -> Verdict {
        evaluate(1, SENDER, headers)
    }

    #[test]
    fn allows_manual_mail_and_distinguishes_whole_tokens() {
        assert_eq!(assess(&[]), Allow);
        let fields = [
            PATH,
            ("From", "\"Example, Person\"\t<person@example.test>"),
            ("Sender", "postmastering@xn--bcher-kva.test"),
            ("Subject", "hello\tworld"),
            ("Auto-Submitted", "\tNO\t; reason=manual; x=\"a b\""),
            ("Precedence", "listings"),
            ("X-List-Id", "ordinary"),
            ("X-Auto-Response-Suppress", "NDR,\tAlligator, NoOOF"),
        ];
        assert_eq!(evaluate(1, "<person@example.test>", &fields), Allow);
    }

    #[test]
    fn neither_source_can_override_a_null_path() {
        for path in ["", "<>"] {
            assert_eq!(evaluate(1, path, &[PATH]), Suppress(NullReversePath));
        }
        for path in ["<>", " \t<>\t", "< \t>"] {
            let null = ("rEtUrN-pAtH", path);
            assert_eq!(assess(&[PATH, null]), Suppress(NullReversePath));
            assert_eq!(assess(&[null, PATH]), Suppress(NullReversePath));
        }
        assert_eq!(assess(&[PATH, PATH]), Suppress(InvalidHeaders));
        for path in [
            "",
            "<other@example.test>",
            "<missing",
            "<per\tson@example.test>",
        ] {
            assert_eq!(assess(&[("Return-Path", path)]), Suppress(InvalidHeaders));
        }
    }

    #[test]
    fn only_one_explicit_manual_submission_is_safe() {
        let manual = ("Auto-Submitted", "no");
        assert_eq!(assess(&[manual]), Allow);
        assert_eq!(assess(&[manual, manual]), Suppress(AutoSubmitted));
        for value in [
            "auto-replied",
            "\tauto-generated; reason=test",
            "extension",
            "",
            "nope",
            "no; auto-replied",
            "no, auto-generated",
        ] {
            let field = ("AUTO-submitted", value);
            assert_eq!(assess(&[field]), Suppress(AutoSubmitted));
            assert_eq!(assess(&[manual, field]), Suppress(AutoSubmitted));
            assert_eq!(assess(&[field, manual]), Suppress(AutoSubmitted));
        }
    }

    #[test]
    fn checks_every_field_and_every_token() {
        for value in ["\tBuLk ", "junk", "LiSt", "normal,\tlist", "auto_reply"] {
            let fields = [("Precedence", "normal"), ("pReCeDeNcE", value)];
            assert_eq!(assess(&fields), Suppress(BulkPrecedence));
        }
        for name in ["LiSt-Id", "LIST-Unsubscribe", "list-custom"] {
            assert_eq!(assess(&[(name, "")]), Suppress(MailingList));
        }
        for value in ["aLL", "\tOoF", "DR,\toof\t, RN", "AutoReply"] {
            let benign = ("X-Auto-Response-Suppress", "None");
            let veto = ("x-auto-response-suppress", value);
            assert_eq!(
                assess(&[benign, veto, benign]),
                Suppress(ResponseSuppressed)
            );
        }
        for value in ["", "DR,,RN", "DR\tOOF"] {
            assert_eq!(
                assess(&[("X-Auto-Response-Suppress", value)]),
                Suppress(InvalidHeaders)
            );
        }
    }

    #[test]
    fn rejects_role_mailboxes_at_every_sender_boundary() {
        for local in ["PostMaster", "MAILER-daemon", "postmaster+tag"] {
            let address = format!("{local}@example.test");
            assert_eq!(evaluate(1, &address, &[]), Suppress(SystemSender));
            let display = format!("Delivery Agent\t<{address}>");
            for name in ["from", "SeNDer"] {
                assert_eq!(assess(&[(name, &display)]), Suppress(SystemSender));
                assert_eq!(assess(&[(name, &address)]), Suppress(SystemSender));
            }
        }
        assert_eq!(assess(&[("From", SENDER); 2]), Suppress(InvalidHeaders));
        assert_eq!(
            assess(&[("From", "postmaster@example.test, <person@example.test>")]),
            Suppress(InvalidHeaders)
        );
    }

    #[test]
    fn malformed_senders_and_invalid_scope_fail_closed() {
        assert_eq!(evaluate(0, "", &[]), Suppress(InvalidScope));
        for address in [
            " postmaster@example.test",
            "user\t@example.test",
            "user@example.test\r\n",
            "user\u{200b}@example.test",
            "a..b@example.test",
            "a@0x08080808",
            "a@0X08.0x08",
            "a@xn--a.test",
            "a@b@example.test",
            "<person@example.test",
            &format!("{}@example.test", "a".repeat(65)),
            &"a".repeat(257),
        ] {
            assert_eq!(evaluate(1, address, &[]), Suppress(InvalidSender));
        }
    }

    #[test]
    fn rejects_injection_and_invisible_characters_even_in_unrelated_fields() {
        for name in [
            "",
            "List-Id ",
            "Bad:Name",
            "Auto\t-Submitted",
            "L\u{202e}ist",
        ] {
            assert_eq!(assess(&[(name, "x")]), Suppress(InvalidHeaders));
        }
        for c in [
            '\r',
            '\n',
            '\0',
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
            let value = format!("text{c}more");
            assert_eq!(assess(&[("Subject", &value)]), Suppress(InvalidHeaders));
        }
    }

    #[test]
    fn enforces_count_line_and_serialized_block_limits_without_truncation() {
        assert_eq!(assess(&[("X", ""); MAX_HEADERS]), Allow);
        assert_eq!(
            assess(&[("X", ""); MAX_HEADERS + 1]),
            Suppress(InvalidHeaders)
        );
        let line = "x".repeat(MAX_LINE_BYTES - "X: ".len());
        assert_eq!(assess(&[("X", &line)]), Allow);
        assert_eq!(
            assess(&[("X", &format!("{line}x"))]),
            Suppress(InvalidHeaders)
        );
        // 128 serialized fields of 512 bytes each fill exactly 64 KiB.
        let value = "x".repeat(MAX_HEADER_BYTES / MAX_HEADERS - "X: \r\n".len());
        let mut fields = [("X", value.as_str()); MAX_HEADERS];
        assert_eq!(assess(&fields), Allow);
        fields[0].0 = "XX";
        assert_eq!(assess(&fields), Suppress(InvalidHeaders));
    }

    #[test]
    fn debug_contains_only_fixed_verdicts() {
        let result = assess(&[("List-ID", "private-list@example.test")]);
        assert_eq!(format!("{result:?}"), "Suppress(MailingList)");
        let result = evaluate(1, "invalid-personal-data", &[]);
        assert_eq!(format!("{result:?}"), "Suppress(InvalidSender)");
    }
}
