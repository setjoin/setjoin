//! In-memory OOF gate for one authorized mailbox. Keep the guard across
//! deliveries and retries. Supply the live directory classification of MAIL
//! FROM and all unfolded headers, including duplicates. Only an admitted
//! delivery may reserve a reply. The caller owns dispatch and durable state.
//! Unfolded field values may contain horizontal tabs but no line breaks.
//! Both reply bodies may span lines and contain horizontal tabs, CR and LF.
#![forbid(unsafe_code)]

use crate::oof_engine::{AutoReply, ExternalAudience, Incoming, OofSettings, OofState, SenderKind};
use crate::oof_suppression_ledger::{LedgerError, OofScope, OofSuppressionLedger};

const MAX_MAILBOX_ADDRESSES: usize = 256;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 256;
const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
pub struct ReplyPolicy<'a> {
    pub scope: OofScope,
    /// Complete directory snapshot, primary address followed by all aliases.
    pub mailbox_addresses: &'a [&'a str],
    pub settings: OofSettings<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suppression {
    InvalidPolicy,
    Inactive,
    SelfSend,
    OutsideAudience,
    Ledger(LedgerError),
}

pub struct OofReplyLoopGuard {
    scope: OofScope,
    ledger: OofSuppressionLedger,
}

impl OofReplyLoopGuard {
    /// Supply a dedicated random key and a positive per-sender cooldown in
    /// seconds (86,400 for daily replies). Full ledgers never evict live keys.
    pub fn new(
        scope: OofScope,
        key: &[u8; 32],
        cooldown_secs: i64,
        max_senders: usize,
    ) -> Result<Self, LedgerError> {
        Ok(Self {
            scope,
            ledger: OofSuppressionLedger::new(scope, key, cooldown_secs, max_senders)?,
        })
    }

    /// Only the trusted settings owner can start a new OOF window. Body
    /// edits and audience changes within the current window keep its epoch.
    pub fn advance_epoch(&mut self, next: OofScope) -> Result<(), LedgerError> {
        self.ledger.advance_epoch(next)?;
        self.scope = next;
        Ok(())
    }

    /// Use nondecreasing UTC Unix seconds. Success reserves the envelope
    /// sender even if dispatch later has an unknown outcome. Send using
    /// [AutoReply::REVERSE_PATH] and [AutoReply::AUTO_SUBMITTED].
    pub fn evaluate<'m, 's>(
        &mut self,
        now: i64,
        policy: ReplyPolicy<'s>,
        message: &Incoming<'m>,
    ) -> Result<AutoReply<'m, 's>, Suppression> {
        if policy.scope != self.scope {
            return Err(Suppression::Ledger(LedgerError::ScopeMismatch));
        }
        policy.validate()?;
        let settings = policy.settings;
        if !settings.state.is_active(now) {
            return Err(Suppression::Inactive);
        }
        let to = envelope_address(message.reverse_path)
            .ok_or(Suppression::Ledger(LedgerError::InvalidReversePath))?;
        if policy
            .mailbox_addresses
            .iter()
            .any(|address| address.eq_ignore_ascii_case(to))
        {
            return Err(Suppression::SelfSend);
        }
        let body = match (message.sender_kind, settings.external_audience) {
            (SenderKind::Internal, _) => settings.internal_body,
            (SenderKind::KnownExternal, ExternalAudience::Known) | (_, ExternalAudience::All) => {
                settings.external_body
            }
            _ => return Err(Suppression::OutsideAudience),
        };

        // The ledger checks field syntax, Auto-Submitted, Precedence, list
        // headers and X-Auto-Response-Suppress before changing history.
        check_header_text(message.headers).map_err(Suppression::Ledger)?;
        self.ledger
            .reserve(policy.scope, now, message)
            .map_err(Suppression::Ledger)?;
        Ok(AutoReply { to, body })
    }
}

impl ReplyPolicy<'_> {
    fn validate(self) -> Result<(), Suppression> {
        let settings = self.settings;
        if !(1..=MAX_MAILBOX_ADDRESSES).contains(&self.mailbox_addresses.len())
            || !self.mailbox_addresses.iter().all(|a| valid_address(a))
            || matches!(settings.state, OofState::Scheduled { start, end } if start >= end)
            || [settings.internal_body, settings.external_body]
                .iter()
                .any(|body| {
                    body.len() > MAX_BODY_BYTES
                        || body.contains(|c| !matches!(c, '\t' | '\r' | '\n') && unsafe_text(c))
                })
        {
            return Err(Suppression::InvalidPolicy);
        }
        if settings.state != OofState::Disabled
            && (settings.internal_body.trim().is_empty()
                || (settings.external_audience != ExternalAudience::None
                    && settings.external_body.trim().is_empty()))
        {
            return Err(Suppression::InvalidPolicy);
        }
        Ok(())
    }
}

fn unsafe_text(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}')
}

// Bound this extra pass independently of the ledger. HTAB is the only
// control permitted in an unfolded field value.
fn check_header_text(headers: &[(&str, &str)]) -> Result<(), LedgerError> {
    if headers.len() > MAX_HEADERS {
        return Err(LedgerError::InvalidHeaders);
    }
    let mut remaining = MAX_HEADER_BYTES;
    for &(name, value) in headers {
        remaining = remaining
            .checked_sub(name.len())
            .and_then(|left| left.checked_sub(value.len()))
            .ok_or(LedgerError::InvalidHeaders)?;
        // Keep token boundaries unambiguous for the ledger. Quoting or
        // non-ASCII spacing must not hide a bulk or OOF token.
        let token_field = name.eq_ignore_ascii_case("Precedence")
            || name.eq_ignore_ascii_case("X-Auto-Response-Suppress");
        if value.contains(|c| c != '\t' && unsafe_text(c))
            || (token_field
                && (value.trim().is_empty()
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_ \t,;()".contains(&b))))
        {
            return Err(LedgerError::InvalidHeaders);
        }
    }
    Ok(())
}

fn envelope_address(path: &str) -> Option<&str> {
    if path.len() > 256 {
        return None;
    }
    let path = path.trim_matches(' ');
    let address = match path.strip_prefix('<') {
        Some(inner) => inner.strip_suffix('>')?,
        None => path,
    };
    valid_address(address).then_some(address)
}

// Match the ledger's ASCII dot-atom subset for both sides of self comparison.
fn valid_address(address: &str) -> bool {
    if address.len() > 254 {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oof_suppression_ledger::{MAX_ENTRIES, MAX_TTL_SECS};
    use setjoin_contracts::ids::MailboxId;

    const KEY: [u8; 32] = [9; 32];
    const FIRST: &str = "first@example.net";

    fn policy() -> ReplyPolicy<'static> {
        ReplyPolicy {
            scope: OofScope {
                mailbox_id: MailboxId::new(7).expect("positive fixture ID"),
                oof_epoch: 1,
            },
            mailbox_addresses: &["owner@example.org", "alias@example.org"],
            settings: OofSettings {
                state: OofState::Enabled,
                external_audience: ExternalAudience::All,
                internal_body: "Contact my team",
                external_body: "Away",
            },
        }
    }

    fn incoming(reverse_path: &str) -> Incoming<'_> {
        Incoming {
            reverse_path,
            sender_kind: SenderKind::UnknownExternal,
            headers: &[],
        }
    }

    #[test]
    fn only_the_envelope_can_supply_a_reply_target() -> Result<(), LedgerError> {
        let live = policy();
        let mut guard = OofReplyLoopGuard::new(live.scope, &KEY, 10, 1)?;
        for path in [
            "",
            " <> ",
            "< >",
            "first@",
            "a..b@example.net",
            "a@-bad.test",
            "<first@example.net",
            "name <first@example.net>",
            "\tfirst@example.net",
            "first@example.net\r\n",
            "first\u{202e}@example.net",
            &" ".repeat(257),
        ] {
            let message = Incoming {
                headers: &[("From", FIRST), ("Reply-To", FIRST)],
                ..incoming(path)
            };
            assert_eq!(
                guard.evaluate(0, live, &message),
                Err(Suppression::Ledger(LedgerError::InvalidReversePath))
            );
        }
        for path in ["OWNER@example.org", " <Alias@EXAMPLE.ORG> "] {
            assert_eq!(
                guard.evaluate(0, live, &incoming(path)),
                Err(Suppression::SelfSend)
            );
        }
        let message = Incoming {
            headers: &[
                ("From", "owner@example.org"),
                ("Reply-To", "other@example.net"),
            ],
            ..incoming(" <First@Example.net> ")
        };
        assert_eq!(
            guard.evaluate(0, live, &message),
            Ok(AutoReply {
                to: "First@Example.net",
                body: "Away"
            })
        );
        Ok(())
    }

    #[test]
    fn loop_fields_never_consume_a_slot() -> Result<(), LedgerError> {
        use LedgerError::{AutoSubmitted, InvalidHeaders, MailingList, ResponseSuppressed};
        let live = policy();
        let mut guard = OofReplyLoopGuard::new(live.scope, &KEY, 10, 1)?;
        for (header, reason) in [
            (AutoReply::AUTO_SUBMITTED, AutoSubmitted),
            (("auto-submitted", "auto-generated"), AutoSubmitted),
            (("Auto-Submitted", ""), AutoSubmitted),
            (("Auto-Submitted", "unknown"), AutoSubmitted),
            (("Auto-Submitted", "no; x=y, auto-replied"), AutoSubmitted),
            (("PRECEDENCE", "normal, BuLk"), MailingList),
            (("Precedence", "normal\tbulk"), MailingList),
            (("Precedence", "\t"), InvalidHeaders),
            (("Precedence", "list"), MailingList),
            (("precedence", "junk (automated)"), MailingList),
            (("Precedence", "\u{a0}bulk"), InvalidHeaders),
            (("Precedence", "\"list\""), InvalidHeaders),
            (("lIsT-iD", ""), MailingList),
            (("List-Post", "<mailto:list@example.net>"), MailingList),
            (("List-Unsubscribe", ""), MailingList),
            (("X-Mailing-List", "yes"), MailingList),
            (("X-Auto-Response-Suppress", "DR, oOf"), ResponseSuppressed),
            (("X-Auto-Response-Suppress", "DR\tOOF"), ResponseSuppressed),
            (("X-Auto-Response-Suppress", "DR/OOF"), InvalidHeaders),
        ] {
            let message = Incoming {
                headers: &[("Precedence", "normal"), header],
                ..incoming(FIRST)
            };
            assert_eq!(
                guard.evaluate(0, live, &message),
                Err(Suppression::Ledger(reason)),
                "{header:?}"
            );
        }
        for repeated in ["NO", "auto-replied"] {
            let message = Incoming {
                headers: &[("Auto-Submitted", "no"), ("AUTO-SUBMITTED", repeated)],
                ..incoming(FIRST)
            };
            assert_eq!(
                guard.evaluate(0, live, &message),
                Err(Suppression::Ledger(AutoSubmitted))
            );
        }
        let manual = Incoming {
            headers: &[
                ("Subject", "one\ttwo"),
                ("Auto-Submitted", " No ;\tx=y"),
                ("Precedence", "\tnormal"),
                ("X-Auto-Response-Suppress", "DR,\tNDR"),
            ],
            ..incoming(FIRST)
        };
        assert!(guard.evaluate(0, live, &manual).is_ok());
        Ok(())
    }

    #[test]
    fn audience_uses_only_the_corresponding_body() -> Result<(), LedgerError> {
        use SenderKind::{Internal, KnownExternal, UnknownExternal};
        for (audience, sender, expected) in [
            (ExternalAudience::None, Internal, Ok("Contact my team")),
            (ExternalAudience::All, Internal, Ok("Contact my team")),
            (ExternalAudience::Known, KnownExternal, Ok("Away")),
            (ExternalAudience::All, UnknownExternal, Ok("Away")),
            (
                ExternalAudience::None,
                KnownExternal,
                Err(Suppression::OutsideAudience),
            ),
            (
                ExternalAudience::Known,
                UnknownExternal,
                Err(Suppression::OutsideAudience),
            ),
        ] {
            let mut live = policy();
            live.settings.external_audience = audience;
            let mut guard = OofReplyLoopGuard::new(live.scope, &KEY, 10, 1)?;
            let message = Incoming {
                sender_kind: sender,
                ..incoming(FIRST)
            };
            assert_eq!(guard.evaluate(0, live, &message).map(|r| r.body), expected);
            if expected.is_err() {
                assert!(guard.evaluate(0, policy(), &message).is_ok());
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_policy_and_scope_precede_inactive_and_bounce_checks() -> Result<(), LedgerError> {
        let mut live = policy();
        let mut guard = OofReplyLoopGuard::new(live.scope, &KEY, 10, 1)?;
        live.settings.state = OofState::Disabled;
        let bounce = incoming(AutoReply::REVERSE_PATH);
        for addresses in [
            &[] as &[&str],
            &["owner@example.org", "bad alias"],
            &["a@example.org"; MAX_MAILBOX_ADDRESSES + 1],
        ] {
            let invalid = ReplyPolicy {
                mailbox_addresses: addresses,
                ..live
            };
            assert_eq!(
                guard.evaluate(0, invalid, &bounce),
                Err(Suppression::InvalidPolicy)
            );
        }
        live.scope.oof_epoch = 2;
        assert_eq!(
            guard.evaluate(0, live, &bounce),
            Err(Suppression::Ledger(LedgerError::ScopeMismatch))
        );
        live = policy();
        live.settings.state = OofState::Scheduled { start: 1, end: 1 };
        assert_eq!(
            guard.evaluate(0, live, &bounce),
            Err(Suppression::InvalidPolicy)
        );
        live.settings.state = OofState::Scheduled { start: 1, end: 2 };
        let message = incoming(FIRST);
        assert_eq!(
            guard.evaluate(0, live, &message),
            Err(Suppression::Inactive)
        );
        assert!(guard.evaluate(1, live, &message).is_ok());
        assert_eq!(
            guard.evaluate(2, live, &message),
            Err(Suppression::Inactive)
        );
        Ok(())
    }

    #[test]
    fn multiline_reply_bodies_preserve_line_breaks_and_tabs() -> Result<(), LedgerError> {
        let mut live = policy();
        live.settings.internal_body = "Away\ntoday\r\n\tContact my team";
        live.settings.external_body = "Away\r\n\tBack Monday\nThank you";
        for (sender_kind, expected) in [
            (SenderKind::Internal, live.settings.internal_body),
            (SenderKind::UnknownExternal, live.settings.external_body),
        ] {
            let mut guard = OofReplyLoopGuard::new(live.scope, &KEY, 10, 1)?;
            let message = Incoming {
                sender_kind,
                ..incoming(FIRST)
            };
            assert_eq!(
                guard.evaluate(0, live, &message).map(|r| r.body),
                Ok(expected)
            );
        }
        Ok(())
    }

    #[test]
    fn unsafe_characters_in_either_reply_body_reject_the_policy() {
        for body in ["Away\x00today", "Away\u{202e}today", "Away\u{2028}today"] {
            let mut internal = policy();
            internal.settings.internal_body = body;
            assert_eq!(internal.validate(), Err(Suppression::InvalidPolicy));

            let mut external = policy();
            external.settings.external_body = body;
            assert_eq!(external.validate(), Err(Suppression::InvalidPolicy));
        }
    }

    #[test]
    fn malformed_text_and_oversize_inputs_fail_closed() -> Result<(), LedgerError> {
        let live = policy();
        let mut guard = OofReplyLoopGuard::new(live.scope, &KEY, 10, 1)?;
        for value in [
            "\0",
            "\r",
            "\n",
            "\u{85}",
            "\u{061c}",
            "\u{200f}",
            "\u{2028}",
            "\u{2029}",
            "\u{202e}",
            "\u{2066}",
            "\u{2069}",
            &"a".repeat(MAX_HEADER_BYTES + 1),
        ] {
            let message = Incoming {
                headers: &[("Subject", value)],
                ..incoming(FIRST)
            };
            assert_eq!(
                guard.evaluate(0, live, &message),
                Err(Suppression::Ledger(LedgerError::InvalidHeaders))
            );
            let mut invalid = live;
            invalid.settings.internal_body = value;
            assert_eq!(
                guard.evaluate(0, invalid, &incoming(FIRST)),
                Err(Suppression::InvalidPolicy)
            );
        }
        let message = Incoming {
            headers: &[("X", ""); MAX_HEADERS + 1],
            ..incoming(FIRST)
        };
        assert_eq!(
            guard.evaluate(0, live, &message),
            Err(Suppression::Ledger(LedgerError::InvalidHeaders))
        );
        let mut invalid = live;
        invalid.settings.internal_body = "\t\r\n";
        assert_eq!(
            guard.evaluate(0, invalid, &incoming(FIRST)),
            Err(Suppression::InvalidPolicy)
        );
        let mut invalid = live;
        invalid.settings.external_body = "  ";
        assert_eq!(
            guard.evaluate(0, invalid, &incoming(FIRST)),
            Err(Suppression::InvalidPolicy)
        );
        assert!(guard.evaluate(0, live, &incoming(FIRST)).is_ok());
        Ok(())
    }

    #[test]
    fn cooldown_is_per_sender_and_never_extended_by_retries() -> Result<(), LedgerError> {
        let mut live = policy();
        let mut guard = OofReplyLoopGuard::new(live.scope, &KEY, 10, 2)?;
        let first = incoming(FIRST);
        let second = incoming("second@example.net");
        assert!(guard.evaluate(1, live, &first).is_ok());
        assert!(guard.evaluate(2, live, &second).is_ok());
        live.settings.external_body = "Updated";
        let retry = Incoming {
            sender_kind: SenderKind::Internal,
            ..incoming("<First@EXAMPLE.net>")
        };
        for (now, message, reason) in [
            (0, &first, LedgerError::InvalidTime),
            (i64::MAX, &first, LedgerError::InvalidTime),
            (
                3,
                &incoming("third@example.net"),
                LedgerError::CapacityReached,
            ),
            (10, &retry, LedgerError::AlreadyReplied),
            (11, &second, LedgerError::AlreadyReplied),
        ] {
            assert_eq!(
                guard.evaluate(now, live, message),
                Err(Suppression::Ledger(reason))
            );
        }
        assert_eq!(
            guard.evaluate(11, live, &first).map(|r| r.body),
            Ok("Updated")
        );
        assert!(guard.evaluate(12, live, &second).is_ok());
        Ok(())
    }

    #[test]
    fn only_a_new_window_can_reset_live_history() -> Result<(), LedgerError> {
        let mut live = policy();
        let old = live.scope;
        for (ttl, capacity) in [
            (0, 1),
            (MAX_TTL_SECS + 1, 1),
            (10, 0),
            (10, MAX_ENTRIES + 1),
        ] {
            assert!(matches!(
                OofReplyLoopGuard::new(old, &KEY, ttl, capacity),
                Err(LedgerError::InvalidConfig)
            ));
        }
        let mut guard = OofReplyLoopGuard::new(old, &KEY, 10, 1)?;
        let first = incoming(FIRST);
        assert!(guard.evaluate(0, live, &first).is_ok());
        let other = OofScope {
            mailbox_id: MailboxId::new(8).expect("positive fixture ID"),
            ..old
        };
        assert_eq!(guard.advance_epoch(other), Err(LedgerError::ScopeMismatch));
        guard.advance_epoch(old)?;
        assert_eq!(
            guard.evaluate(1, live, &first),
            Err(Suppression::Ledger(LedgerError::AlreadyReplied))
        );
        live.scope.oof_epoch = 2;
        guard.advance_epoch(live.scope)?;
        assert_eq!(guard.advance_epoch(old), Err(LedgerError::ScopeMismatch));
        assert!(guard.evaluate(1, live, &first).is_ok());
        Ok(())
    }
}
