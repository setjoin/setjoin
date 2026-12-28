//! Exchange preferences for one represented mailbox (#1553, #1562).
//! Supply the authorized mailbox and current tenant ceiling independently of
//! the decoded record. Revalidate on policy changes. Submission authorization,
//! delivery suppression and storage remain with their respective callers.

use setjoin_contracts::ids::MailboxId;
pub use setjoin_http_wire::ews_oof_settings::{
    Duration, ExternalAudience, OofState, MAX_REPLY_BYTES,
};
use setjoin_http_wire::input::time::rfc3339;
use std::ops::Range;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendMode {
    SentAs,
    SendOnBehalf,
}

/// Both flags concern only the additional copy in the represented mailbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SentCopyFlags {
    pub message_copy_for_sent_as_enabled: bool,
    pub message_copy_for_send_on_behalf_enabled: bool,
}

/// V025 defaults for newly provisioned mailboxes. Never default a partial read.
impl Default for SentCopyFlags {
    fn default() -> Self {
        Self {
            message_copy_for_sent_as_enabled: true,
            message_copy_for_send_on_behalf_enabled: true,
        }
    }
}

/// Complete plain-text rule. Disabled requires both replies absent. Enabled and Scheduled
/// require an internal reply, plus a separate external reply exactly when the
/// audience is Known or All. Each body is bounded by [`MAX_REPLY_BYTES`].
/// Only Scheduled takes a duration. All times must be RFC 3339 instants with
/// a trailing `Z`, at or after the Unix epoch, with up to nine fractional digits.
#[derive(Clone, Copy)]
pub struct OofRule<'a> {
    pub state: OofState,
    pub duration: Option<Duration<'a>>,
    pub internal_reply: Option<&'a str>,
    pub external_audience: ExternalAudience,
    pub external_reply: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub struct MailboxPrefs<'a> {
    pub mailbox_id: i64,
    pub sent_copy: SentCopyFlags,
    pub oof: OofRule<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreferenceError {
    MailboxMismatch,
    InvalidWindow,
    InvalidClock,
    InvalidReply,
    ReplyTooLarge,
    ExternalDenied,
}

/// Classify the sender using trusted directory and contact information.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sender {
    Internal,
    KnownExternal,
    UnknownExternal,
}

pub struct ValidatedPrefs<'a> {
    mailbox_id: MailboxId,
    sent_copy: SentCopyFlags,
    oof: OofRule<'a>,
    window: Option<Range<i128>>,
}

impl<'a> MailboxPrefs<'a> {
    /// Validate the entire record before exposing either preference. A missing
    /// external grant must be represented by `ExternalAudience::None`.
    pub fn validate(
        self,
        authorized_mailbox: MailboxId,
        max_external: ExternalAudience,
    ) -> Result<ValidatedPrefs<'a>, PreferenceError> {
        if self.mailbox_id != authorized_mailbox.get() {
            return Err(PreferenceError::MailboxMismatch);
        }

        let rule = self.oof;
        let window = match (rule.state, rule.duration) {
            (OofState::Scheduled, Some(duration)) => {
                let start = utc_nanos(duration.start).ok_or(PreferenceError::InvalidWindow)?;
                let end = utc_nanos(duration.end).ok_or(PreferenceError::InvalidWindow)?;
                if start >= end {
                    return Err(PreferenceError::InvalidWindow);
                }
                Some(start..end)
            }
            (OofState::Disabled | OofState::Enabled, None) => None,
            _ => return Err(PreferenceError::InvalidWindow),
        };

        let enabled = rule.state != OofState::Disabled;
        let external = match (enabled, max_external, rule.external_audience) {
            (_, _, ExternalAudience::None) => false,
            (true, ExternalAudience::Known, ExternalAudience::Known)
            | (true, ExternalAudience::All, ExternalAudience::Known | ExternalAudience::All) => {
                true
            }
            _ => return Err(PreferenceError::ExternalDenied),
        };
        check_reply(rule.internal_reply, enabled)?;
        check_reply(rule.external_reply, external)?;
        Ok(ValidatedPrefs {
            mailbox_id: authorized_mailbox,
            sent_copy: self.sent_copy,
            oof: rule,
            window,
        })
    }
}

fn check_reply(reply: Option<&str>, required: bool) -> Result<(), PreferenceError> {
    let text = match (required, reply) {
        (false, None) => return Ok(()),
        (true, Some(text)) => text,
        _ => return Err(PreferenceError::InvalidReply),
    };
    if text.len() > MAX_REPLY_BYTES {
        return Err(PreferenceError::ReplyTooLarge);
    }
    if text.trim().is_empty() || text.chars().any(forbidden_char) {
        return Err(PreferenceError::InvalidReply);
    }
    Ok(())
}

fn forbidden_char(c: char) -> bool {
    (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
        || matches!(
            c,
            '\u{00ad}' | '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}'
        )
}

// Exchange UTC profile, with up to nine fractional digits. Compare instants
// directly so equivalent spellings compare equal without rounding or subtraction.
fn utc_nanos(value: &str) -> Option<i128> {
    if !(20..=30).contains(&value.len()) || !value.ends_with('Z') {
        return None;
    }
    let nanos = rfc3339(value)?.as_nanosecond();
    (nanos >= 0).then_some(nanos)
}

impl<'a> ValidatedPrefs<'a> {
    /// Return the additional Sent destination. The delegate keeps their own copy.
    pub fn sent_copy_mailbox(&self, mode: SendMode) -> Option<MailboxId> {
        let enabled = match mode {
            SendMode::SentAs => self.sent_copy.message_copy_for_sent_as_enabled,
            SendMode::SendOnBehalf => self.sent_copy.message_copy_for_send_on_behalf_enabled,
        };
        enabled.then_some(self.mailbox_id)
    }

    /// Select literal reply text at an explicit RFC 3339 UTC instant. Stored
    /// schedules outside `[start, end)` are inactive, including expired schedules.
    pub fn reply_for(
        &self,
        sender: Sender,
        now_utc: &str,
    ) -> Result<Option<&'a str>, PreferenceError> {
        let now = utc_nanos(now_utc).ok_or(PreferenceError::InvalidClock)?;
        if self.oof.state == OofState::Disabled
            || self
                .window
                .as_ref()
                .is_some_and(|window| !window.contains(&now))
        {
            return Ok(None);
        }
        Ok(match (sender, self.oof.external_audience) {
            (Sender::Internal, _) => self.oof.internal_reply,
            (Sender::KnownExternal, ExternalAudience::Known | ExternalAudience::All)
            | (Sender::UnknownExternal, ExternalAudience::All) => self.oof.external_reply,
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ExternalAudience::{All, Known, None as Off};
    use Sender::{Internal, KnownExternal, UnknownExternal};

    const NOW: &str = "2028-02-29T12:00:00Z";
    const END: &str = "2028-02-29T12:00:01Z";
    const DISABLED: OofRule<'static> = OofRule {
        state: OofState::Disabled,
        duration: None,
        internal_reply: None,
        external_audience: Off,
        external_reply: None,
    };
    const ENABLED: OofRule<'static> = OofRule {
        state: OofState::Enabled,
        internal_reply: Some("Ask my team"),
        ..DISABLED
    };

    fn mailbox() -> Result<MailboxId, PreferenceError> {
        MailboxId::new(7).map_err(|_| PreferenceError::MailboxMismatch)
    }

    fn prefs(oof: OofRule<'_>) -> MailboxPrefs<'_> {
        MailboxPrefs {
            mailbox_id: 7,
            sent_copy: SentCopyFlags::default(),
            oof,
        }
    }

    fn scheduled<'a>(start: &'a str, end: &'a str) -> OofRule<'a> {
        OofRule {
            state: OofState::Scheduled,
            duration: Some(Duration { start, end }),
            ..ENABLED
        }
    }

    #[test]
    fn sent_flags_are_independent_and_mailbox_scoped() -> Result<(), PreferenceError> {
        let id = mailbox()?;
        let defaults = prefs(DISABLED).validate(id, Off)?;
        assert_eq!(defaults.sent_copy_mailbox(SendMode::SentAs), Some(id));
        assert_eq!(defaults.sent_copy_mailbox(SendMode::SendOnBehalf), Some(id));
        for sent_as in [false, true] {
            for behalf in [false, true] {
                let mut record = prefs(DISABLED);
                record.sent_copy = SentCopyFlags {
                    message_copy_for_sent_as_enabled: sent_as,
                    message_copy_for_send_on_behalf_enabled: behalf,
                };
                let checked = record.validate(id, Off)?;
                assert_eq!(
                    checked.sent_copy_mailbox(SendMode::SentAs),
                    sent_as.then_some(id)
                );
                assert_eq!(
                    checked.sent_copy_mailbox(SendMode::SendOnBehalf),
                    behalf.then_some(id)
                );
            }
        }
        for mailbox_id in [i64::MIN, -1, 0, 8, i64::MAX] {
            let record = MailboxPrefs {
                mailbox_id,
                ..prefs(ENABLED)
            };
            assert_eq!(
                record.validate(id, All).err(),
                Some(PreferenceError::MailboxMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn disabled_and_unused_slots_require_absent_bodies() -> Result<(), PreferenceError> {
        let id = mailbox()?;
        let disabled = prefs(DISABLED).validate(id, All)?;
        for sender in [Internal, KnownExternal, UnknownExternal] {
            assert_eq!(disabled.reply_for(sender, NOW)?, None);
        }
        for rule in [
            OofRule {
                internal_reply: Some("draft"),
                ..DISABLED
            },
            OofRule {
                external_audience: All,
                external_reply: Some("draft"),
                ..DISABLED
            },
            OofRule {
                internal_reply: None,
                ..ENABLED
            },
            OofRule {
                external_reply: Some("draft"),
                ..ENABLED
            },
            OofRule {
                external_audience: Known,
                ..ENABLED
            },
        ] {
            assert!(prefs(rule).validate(id, All).is_err());
        }
        Ok(())
    }

    #[test]
    fn tenant_ceiling_cannot_change_the_requested_audience() -> Result<(), PreferenceError> {
        let id = mailbox()?;
        for ceiling in [Off, Known, All] {
            for audience in [Off, Known, All] {
                let rule = OofRule {
                    external_audience: audience,
                    external_reply: (audience != Off).then_some("Away"),
                    ..ENABLED
                };
                let result = prefs(rule).validate(id, ceiling);
                if matches!((ceiling, audience), (Off, Known | All) | (Known, All)) {
                    assert_eq!(result.err(), Some(PreferenceError::ExternalDenied));
                    continue;
                }
                let checked = result?;
                assert_eq!(checked.reply_for(Internal, NOW)?, Some("Ask my team"));
                assert_eq!(
                    checked.reply_for(KnownExternal, NOW)?,
                    (audience != Off).then_some("Away")
                );
                assert_eq!(
                    checked.reply_for(UnknownExternal, NOW)?,
                    (audience == All).then_some("Away")
                );
            }
        }
        Ok(())
    }

    #[test]
    fn each_reply_has_its_own_utf8_byte_limit() -> Result<(), PreferenceError> {
        let id = mailbox()?;
        let limit = "é".repeat(32 * 1024);
        let over = format!("{limit}x");
        let rule = OofRule {
            internal_reply: Some(&limit),
            external_audience: All,
            external_reply: Some(&limit),
            ..ENABLED
        };
        let checked = prefs(rule).validate(id, All)?;
        assert_eq!(checked.reply_for(Internal, NOW)?, Some(limit.as_str()));
        assert_eq!(
            checked.reply_for(UnknownExternal, NOW)?,
            Some(limit.as_str())
        );
        for invalid in [
            OofRule {
                internal_reply: Some(&over),
                ..rule
            },
            OofRule {
                external_reply: Some(&over),
                ..rule
            },
        ] {
            assert_eq!(
                prefs(invalid).validate(id, All).err(),
                Some(PreferenceError::ReplyTooLarge)
            );
        }
        let text = "  Back tomorrow\r\n\tThanks!  ";
        let plain = OofRule {
            internal_reply: Some(text),
            ..ENABLED
        };
        assert_eq!(
            prefs(plain).validate(id, Off)?.reply_for(Internal, NOW)?,
            Some(text)
        );
        Ok(())
    }

    #[test]
    fn invalid_bodies_reject_the_entire_record() -> Result<(), PreferenceError> {
        let id = mailbox()?;
        for text in [
            "",
            " \t\r\n\u{2003}",
            "\u{200b}",
            "bad\0text",
            "bad\u{7f}",
            "\u{202e}reply",
        ] {
            for rule in [
                OofRule {
                    internal_reply: Some(text),
                    ..ENABLED
                },
                OofRule {
                    external_audience: All,
                    external_reply: Some(text),
                    ..ENABLED
                },
            ] {
                assert_eq!(
                    prefs(rule).validate(id, All).err(),
                    Some(PreferenceError::InvalidReply)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn half_open_window_is_repeatable_to_the_nanosecond() -> Result<(), PreferenceError> {
        let rule = OofRule {
            external_audience: Known,
            external_reply: Some("Away"),
            ..scheduled("2028-02-29T12:00:00.000000001Z", END)
        };
        let checked = prefs(rule).validate(mailbox()?, All)?;
        for _ in 0..2 {
            for (now, active) in [
                (NOW, false),
                ("2028-02-29T12:00:00.000000001Z", true),
                ("2028-02-29T12:00:00.999999999Z", true),
                (END, false),
                ("2028-03-01T00:00:00Z", false),
            ] {
                assert_eq!(
                    checked.reply_for(Internal, now)?,
                    active.then_some("Ask my team")
                );
                assert_eq!(
                    checked.reply_for(KnownExternal, now)?,
                    active.then_some("Away")
                );
                assert_eq!(checked.reply_for(UnknownExternal, now)?, None);
            }
        }
        Ok(())
    }

    #[test]
    fn ambiguous_or_non_increasing_windows_fail_closed() -> Result<(), PreferenceError> {
        let id = mailbox()?;
        let duration = Some(Duration {
            start: NOW,
            end: END,
        });
        for rule in [
            OofRule {
                duration,
                ..DISABLED
            },
            OofRule {
                duration,
                ..ENABLED
            },
            OofRule {
                state: OofState::Scheduled,
                ..ENABLED
            },
            scheduled(NOW, NOW),
            scheduled(NOW, "2028-02-29T12:00:00.000Z"),
            scheduled(END, NOW),
        ] {
            assert_eq!(
                prefs(rule).validate(id, Off).err(),
                Some(PreferenceError::InvalidWindow)
            );
        }
        Ok(())
    }

    #[test]
    fn endpoints_and_clock_require_complete_bounded_utc_instants() -> Result<(), PreferenceError> {
        let id = mailbox()?;
        let checked = prefs(ENABLED).validate(id, Off)?;
        let epoch = "1970-01-01T00:00:00Z";
        let first = prefs(scheduled(epoch, "1970-01-01T00:00:00.000000001Z")).validate(id, Off)?;
        assert_eq!(first.reply_for(Internal, epoch)?, Some("Ask my team"));
        assert_eq!(first.reply_for(Internal, NOW)?, None);
        for invalid in [
            "",
            "1969-12-31T23:59:59.999999999Z",
            "2027-02-29T12:00:00Z",
            "2028-02-29T12:00:60Z",
            "2028-02-29T12:00:00",
            "2028-02-29T12:00:00+00:00",
            "2028-02-29T12:00:00-05:00",
            "2028-02-29T12:00:00z",
            "2028-02-29T12:00:00.0000000001Z",
            "10000-01-01T00:00:00Z",
            "18446744073709551616",
        ] {
            for rule in [scheduled(invalid, END), scheduled(NOW, invalid)] {
                assert_eq!(
                    prefs(rule).validate(id, Off).err(),
                    Some(PreferenceError::InvalidWindow)
                );
            }
            assert_eq!(
                checked.reply_for(Internal, invalid),
                Err(PreferenceError::InvalidClock)
            );
        }
        Ok(())
    }
}
