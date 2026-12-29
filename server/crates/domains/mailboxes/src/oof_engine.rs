//! In-memory out-of-office decisions for one mailbox. The caller supplies UTC
//! Unix seconds, trusted envelope and directory information, and unfolded headers.
//! Keep the engine across deliveries and apply every settings transition.
#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OofState {
    Disabled,
    Enabled,
    Scheduled { start: i64, end: i64 },
}

impl OofState {
    pub fn is_active(self, now: i64) -> bool {
        match self {
            Self::Disabled => false,
            Self::Enabled => true,
            Self::Scheduled { start, end } => (start..end).contains(&now),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalAudience {
    None,
    Known,
    All,
}

#[derive(Clone, Copy)]
pub struct OofSettings<'a> {
    pub state: OofState,
    pub external_audience: ExternalAudience,
    pub internal_body: &'a str,
    pub external_body: &'a str,
}

/// Classify the envelope sender using the organization and the mailbox owner's
/// contacts. A message's From header cannot establish internal membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderKind {
    Internal,
    KnownExternal,
    UnknownExternal,
}

pub struct Incoming<'a> {
    /// SMTP MAIL FROM, bare or angle-bracketed. Use "" or "<>" for a bounce.
    pub reverse_path: &'a str,
    pub sender_kind: SenderKind,
    /// Preserve repeated fields so a benign value cannot mask a suppression.
    pub headers: &'a [(&'a str, &'a str)],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suppression {
    Inactive,
    InvalidReversePath,
    SelfSend,
    AutoSubmitted,
    Precedence,
    MailingList,
    ResponseSuppressed,
    OutsideAudience,
    EmptyBody,
    AlreadyReplied,
    CapacityReached,
}

#[derive(Debug, PartialEq, Eq)]
pub struct AutoReply<'message, 'settings> {
    pub to: &'message str,
    pub body: &'settings str,
}

impl AutoReply<'_, '_> {
    /// Use a null SMTP reverse-path and mark the outgoing message as automatic.
    pub const REVERSE_PATH: &'static str = "<>";
    pub const AUTO_SUBMITTED: (&'static str, &'static str) = ("Auto-Submitted", "auto-replied");
}

pub struct OofEngine<'a> {
    mailbox: &'a str,
    settings: OofSettings<'a>,
    max_senders: usize,
    replied: HashSet<String>,
}

impl<'a> OofEngine<'a> {
    /// The mailbox is its canonical bare address. Once full, suppress additional
    /// senders until the next window. Evicting a key could reopen a reply loop.
    pub fn new(mailbox: &'a str, settings: OofSettings<'a>, max_senders: usize) -> Self {
        Self {
            mailbox: mailbox.trim(),
            settings,
            max_senders,
            replied: HashSet::new(),
        }
    }

    /// One continuous Enabled period or one scheduled interval is a window.
    /// Editing a body or audience within that window preserves reply history.
    pub fn update_settings(&mut self, settings: OofSettings<'a>) {
        if self.settings.state != settings.state {
            self.replied.clear();
        }
        self.settings = settings;
    }

    /// A successful decision reserves the sender immediately. Suppressions
    /// never consume a slot, including messages outside the scheduled window.
    pub fn evaluate<'m>(
        &mut self,
        now: i64,
        message: Incoming<'m>,
    ) -> Result<AutoReply<'m, 'a>, Suppression> {
        if !self.settings.state.is_active(now) {
            return Err(Suppression::Inactive);
        }
        let to = sender_address(message.reverse_path).ok_or(Suppression::InvalidReversePath)?;
        let sender = identity(to).ok_or(Suppression::InvalidReversePath)?;
        let mailbox = identity(self.mailbox).ok_or(Suppression::InvalidReversePath)?;
        if sender.eq_ignore_ascii_case(&mailbox) {
            return Err(Suppression::SelfSend);
        }
        let mut seen_auto = false;
        for &(name, value) in message.headers {
            let name = name.trim();
            if name.eq_ignore_ascii_case("Auto-Submitted") {
                if seen_auto || !crate::oof_suppression_ledger::explicitly_manual(value) {
                    return Err(Suppression::AutoSubmitted);
                }
                seen_auto = true;
            } else if let Some(reason) = header_suppression(name, value.trim()) {
                return Err(reason);
            }
        }

        let body = match (message.sender_kind, self.settings.external_audience) {
            (SenderKind::Internal, _) => self.settings.internal_body,
            (SenderKind::KnownExternal, ExternalAudience::Known) | (_, ExternalAudience::All) => {
                self.settings.external_body
            }
            _ => return Err(Suppression::OutsideAudience),
        };
        if body.trim().is_empty() {
            return Err(Suppression::EmptyBody);
        }

        let key = sender.to_ascii_lowercase();
        if self.replied.contains(&key) {
            return Err(Suppression::AlreadyReplied);
        }
        if self.replied.len() >= self.max_senders {
            return Err(Suppression::CapacityReached);
        }
        self.replied.insert(key);
        Ok(AutoReply { to, body })
    }
}

// The SMTP layer parses paths. Bound each stored key to the 256-octet SMTP
// path limit minus angle brackets and reject null or malformed envelope input.
fn sender_address(path: &str) -> Option<&str> {
    let path = path.trim_matches(' ');
    let address = match path.strip_prefix('<') {
        Some(inner) => inner.strip_suffix('>')?,
        None => path,
    };
    if address.len() > 254
        || address.contains(['<', '>'])
        || address.contains(char::is_control)
        || address.contains(char::is_whitespace)
    {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    if !(1..=64).contains(&local.len()) || domain.is_empty() || domain.contains('@') {
        return None;
    }
    Some(address)
}

// RFC 5321 quoted forms compare equally. Keep the original path for delivery.
fn identity(address: &str) -> Option<Cow<'_, str>> {
    if !address.starts_with('"') {
        return Some(Cow::Borrowed(address));
    }
    let parsed = crate::mimeutil::parse_address(address.as_bytes()).ok()?;
    if !parsed.name.is_empty() {
        return None;
    }
    String::from_utf8(parsed.address).ok().map(Cow::Owned)
}

fn header_suppression(name: &str, value: &str) -> Option<Suppression> {
    if name
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("List-"))
        || name.eq_ignore_ascii_case("Mailing-List")
        || name.eq_ignore_ascii_case("X-Mailing-List")
    {
        return Some(Suppression::MailingList);
    } else if name.eq_ignore_ascii_case("Precedence") {
        if has_token(value, &["bulk", "list", "junk", "auto_reply"]) {
            return Some(Suppression::Precedence);
        }
    } else if name.eq_ignore_ascii_case("X-Auto-Response-Suppress")
        && has_token(value, &["All", "OOF", "AutoReply"])
    {
        return Some(Suppression::ResponseSuppressed);
    }
    None
}

fn has_token(value: &str, tokens: &[&str]) -> bool {
    value
        .split([',', ';', ' ', '\t', '(', ')'])
        .any(|part| tokens.iter().any(|token| part.eq_ignore_ascii_case(token)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAILBOX: &str = "owner@example.org";
    const SETTINGS: OofSettings<'static> = OofSettings {
        state: OofState::Enabled,
        external_audience: ExternalAudience::All,
        internal_body: "Ask my team",
        external_body: "Away",
    };

    fn incoming(reverse_path: &str) -> Incoming<'_> {
        Incoming {
            reverse_path,
            sender_kind: SenderKind::UnknownExternal,
            headers: &[],
        }
    }

    #[test]
    fn only_active_windows_reply() {
        use OofState::*;
        assert!(!Disabled.is_active(0));
        assert!(Enabled.is_active(i64::MIN));
        assert!(Enabled.is_active(i64::MAX));
        for (start, end) in [(10, 10), (11, 10)] {
            assert!(!Scheduled { start, end }.is_active(10));
        }
        let mut settings = SETTINGS;
        settings.state = Scheduled { start: 10, end: 20 };
        let mut engine = OofEngine::new(MAILBOX, settings, 2);
        let first = || incoming("first@example.net");
        assert_eq!(engine.evaluate(9, first()), Err(Suppression::Inactive));
        assert!(engine.evaluate(10, first()).is_ok());
        assert!(engine.evaluate(19, incoming("last@example.net")).is_ok());
        assert_eq!(engine.evaluate(20, first()), Err(Suppression::Inactive));
        assert_eq!(
            engine.evaluate(15, first()),
            Err(Suppression::AlreadyReplied)
        );

        settings.state = Scheduled { start: 20, end: 30 };
        engine.update_settings(settings);
        assert!(engine.evaluate(20, first()).is_ok());
    }

    #[test]
    fn audience_selects_only_the_corresponding_body() {
        use ExternalAudience::{All, Known, None};
        use SenderKind::*;
        for (external_audience, sender_kind, expected) in [
            (None, Internal, Ok("Ask my team")),
            (Known, Internal, Ok("Ask my team")),
            (All, Internal, Ok("Ask my team")),
            (None, KnownExternal, Err(Suppression::OutsideAudience)),
            (None, UnknownExternal, Err(Suppression::OutsideAudience)),
            (Known, KnownExternal, Ok("Away")),
            (Known, UnknownExternal, Err(Suppression::OutsideAudience)),
            (All, KnownExternal, Ok("Away")),
            (All, UnknownExternal, Ok("Away")),
        ] {
            let settings = OofSettings {
                external_audience,
                ..SETTINGS
            };
            let mut engine = OofEngine::new(MAILBOX, settings, 1);
            let message = Incoming {
                sender_kind,
                ..incoming("sender@example.net")
            };
            assert_eq!(
                engine.evaluate(0, message).map(|reply| reply.body),
                expected
            );
        }
    }

    #[test]
    fn denied_or_empty_external_reply_never_leaks_internal_body_or_consumes_a_slot() {
        let mut settings = OofSettings {
            external_audience: ExternalAudience::Known,
            external_body: "  ",
            ..SETTINGS
        };
        let mut engine = OofEngine::new(MAILBOX, settings, 1);
        let message = || incoming("sender@example.net");
        assert_eq!(
            engine.evaluate(0, message()),
            Err(Suppression::OutsideAudience)
        );
        settings.external_audience = ExternalAudience::All;
        engine.update_settings(settings);
        assert_eq!(engine.evaluate(1, message()), Err(Suppression::EmptyBody));
        engine.update_settings(SETTINGS);
        assert!(engine.evaluate(2, message()).is_ok());
    }

    #[test]
    fn suppresses_bounces_self_and_malformed_paths() {
        let mut engine = OofEngine::new(MAILBOX, SETTINGS, 1);
        let oversized = format!("{}@example.net", "x".repeat(254));
        for path in [
            "",
            "   ",
            " <> ",
            "< >",
            "bad",
            "a@b\r\nBcc: c@d",
            "other@example.org\r\n",
            "\n<other@example.org>",
            &oversized,
        ] {
            assert_eq!(
                engine.evaluate(0, incoming(path)),
                Err(Suppression::InvalidReversePath)
            );
        }
        for path in [MAILBOX, " <OWNER@Example.org> "] {
            assert_eq!(
                engine.evaluate(0, incoming(path)),
                Err(Suppression::SelfSend)
            );
        }
        assert!(engine.evaluate(0, incoming("other@example.org")).is_ok());
    }

    #[test]
    fn quoted_paths_cannot_bypass_self_or_repeat_suppression() {
        let mut engine = OofEngine::new(MAILBOX, SETTINGS, 2);
        assert_eq!(
            engine.evaluate(0, incoming(r#""OWNER"@example.org"#)),
            Err(Suppression::SelfSend)
        );
        assert_eq!(
            engine.evaluate(0, incoming(r#""broken@example.net"#)),
            Err(Suppression::InvalidReversePath)
        );
        let first = r#""First"@example.net"#;
        assert_eq!(
            engine.evaluate(1, incoming(first)).map(|reply| reply.to),
            Ok(first)
        );
        assert_eq!(
            engine.evaluate(2, incoming("first@example.net")),
            Err(Suppression::AlreadyReplied)
        );
        assert!(engine.evaluate(3, incoming("second@example.net")).is_ok());
        assert_eq!(
            engine.evaluate(4, incoming(r#"<"second"@example.net>"#)),
            Err(Suppression::AlreadyReplied)
        );
    }

    #[test]
    fn oversized_local_part_does_not_reserve_a_reply() {
        let mut engine = OofEngine::new(MAILBOX, SETTINGS, 1);
        let local = "x".repeat(64);
        let oversized = format!("<{local}x@example.net>");
        assert_eq!(
            engine.evaluate(0, incoming(&oversized)),
            Err(Suppression::InvalidReversePath)
        );
        let valid = format!("{local}@example.net");
        assert_eq!(
            engine.evaluate(0, incoming(&valid)).map(|reply| reply.to),
            Ok(valid.as_str())
        );
    }

    #[test]
    fn ambiguous_auto_submitted_does_not_reserve_a_reply() {
        let mut engine = OofEngine::new(MAILBOX, SETTINGS, 1);
        let manual = ("Auto-Submitted", "no; x=y");
        for headers in [
            &[("Auto-Submitted", "no; x=y, auto-replied")][..],
            &[manual, ("AUTO-SUBMITTED", "no")],
        ] {
            let message = Incoming {
                headers,
                ..incoming("sender@example.net")
            };
            assert_eq!(engine.evaluate(0, message), Err(Suppression::AutoSubmitted));
        }
        let message = Incoming {
            headers: &[manual],
            ..incoming("sender@example.net")
        };
        assert!(engine.evaluate(0, message).is_ok());
    }

    #[test]
    fn loop_headers_suppress_even_after_a_benign_field() {
        use Suppression::*;
        let mut engine = OofEngine::new(MAILBOX, SETTINGS, 1);
        for (name, value, reason) in [
            ("AUTO-SUBMITTED", "auto-generated", AutoSubmitted),
            ("Auto-Submitted", "auto-replied; x=y", AutoSubmitted),
            ("auto-submitted", "unknown", AutoSubmitted),
            ("auto-submitted", "", AutoSubmitted),
            ("Precedence", "  BuLk ", Precedence),
            ("precedence", "list", Precedence),
            ("PRECEDENCE", "junk", Precedence),
            ("Precedence", "normal, Auto_Reply", Precedence),
            ("list-ID", "", MailingList),
            ("List-Id", "<list.example.org>", MailingList),
            ("lIsT-Post", "<mailto:list@example.org>", MailingList),
            ("List-Unsubscribe", "", MailingList),
            ("Mailing-List", "list", MailingList),
            ("X-Mailing-List", "yes", MailingList),
            ("X-Auto-Response-Suppress", "ALL", ResponseSuppressed),
            (
                "x-auto-response-suppress",
                "DR, oOf, NRN",
                ResponseSuppressed,
            ),
            ("X-Auto-Response-Suppress", "AutoReply", ResponseSuppressed),
        ] {
            let message = Incoming {
                headers: &[("Auto-Submitted", "no"), (name, value)],
                ..incoming("sender@example.net")
            };
            assert_eq!(engine.evaluate(0, message), Err(reason), "{name} {value}");
        }
        let message = Incoming {
            headers: &[
                ("Auto-Submitted", " No ; x=y"),
                ("Precedence", "normal"),
                ("X-Auto-Response-Suppress", "DR, NDR, RN, NRN"),
                ("From", "someone-else@example.net"),
            ],
            ..incoming("<sender@example.net>")
        };
        assert_eq!(
            engine.evaluate(0, message),
            Ok(AutoReply {
                to: "sender@example.net",
                body: "Away",
            })
        );
    }

    #[test]
    fn capacity_never_evicts_a_sender_and_reactivation_resets_history() {
        let first = || incoming("<First@example.net>");
        let second = || incoming("second@example.net");
        let mut engine = OofEngine::new(MAILBOX, SETTINGS, 1);
        assert!(engine.evaluate(0, first()).is_ok());
        assert_eq!(
            engine.evaluate(1, second()),
            Err(Suppression::CapacityReached)
        );
        engine.update_settings(OofSettings {
            external_body: "Changed",
            ..SETTINGS
        });
        assert_eq!(
            engine.evaluate(86_400, incoming("first@EXAMPLE.NET")),
            Err(Suppression::AlreadyReplied)
        );
        engine.update_settings(OofSettings {
            state: OofState::Disabled,
            ..SETTINGS
        });
        assert_eq!(engine.evaluate(86_401, first()), Err(Suppression::Inactive));
        engine.update_settings(SETTINGS);
        assert!(engine.evaluate(86_402, first()).is_ok());

        let mut closed = OofEngine::new(MAILBOX, SETTINGS, 0);
        assert_eq!(
            closed.evaluate(0, first()),
            Err(Suppression::CapacityReached)
        );
    }
}
