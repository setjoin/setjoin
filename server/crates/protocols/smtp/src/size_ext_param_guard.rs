//! RFC 1870 admission for one SMTP session advertising SIZE. Keep this guard
//! across envelopes and RSET. Sender, relay and framing checks remain separate.
//! Pass trusted session evidence on every event. Discard staged data on error
//! and close on termination. Never recreate the guard to clear a refusal.
#![forbid(unsafe_code)]

use crate::ehlo_verb_allowlist_guard::MAX_WIRE_LINE;
use crate::envelope::{self, Envelope};
use crate::envelope_sender_size_guard::MAX_MAILBOX_BYTES;
use crate::framing::MAX_MESSAGE;
use crate::rcpt_limit_window_guard::MAX_RECIPIENTS;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;

const MAX_ARGUMENT: usize = MAX_WIRE_LINE - b"MAIL \r\n".len();
/// Keep both running totals representable as signed 64-bit byte counts,
/// like the listener's bytes_received.
pub const MAX_TOTAL_BYTES: u64 = i64::MAX as u64;

/// Listener routing and connection identity, never taken from the wire.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    /// Nonzero numeric value of the listener's hexadecimal session ID.
    pub session_id: u64,
    pub generation: Generation,
}

pub enum Source<'a> {
    /// Unauthenticated MTA on a trusted tenant route.
    Inbound,
    /// Live principal from the submission gate.
    Submission(&'a UserPrincipal),
}

/// The positive message cap must fit the listener limit and both cumulative
/// caps. Neither cumulative cap may exceed [MAX_TOTAL_BYTES].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_message_bytes: u64,
    pub max_session_bytes: u64,
    /// Sum of payload bytes times accepted RCPT count across the session.
    pub max_recipient_bytes: u64,
}

/// Internal diagnostics. Never echo parser input or identity on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Abuse {
    Syntax,
    ProtocolViolation,
    MessageLimit,
    SessionLimit,
    RecipientLimit,
    TooManyRecipients,
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    InvalidPolicy,
    InvalidClock,
    Terminated(Abuse),
}

pub enum Event<'a> {
    /// Original FROM:<...> argument without the MAIL verb or CRLF.
    Mail(&'a str),
    /// Once per otherwise accepted RCPT, including repeated addresses.
    Recipient,
    /// Charge each span once, after dot transparency, including message
    /// CRLF but excluding framing. Only the final span may be empty.
    Payload {
        bytes: u64,
        last: bool,
    },
    Reset,
    /// Independent terminal evidence, including failures in the wire reader.
    Terminate(Abuse),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub session_bytes: u64,
    pub recipient_bytes: u64,
}

#[derive(Clone, Copy)]
struct Message {
    declared: Option<u64>,
    recipients: u64,
    received: u64,
}

#[derive(Clone, Copy, Default)]
struct State {
    message: Option<Message>,
    usage: Usage,
}

pub struct SizeExtParamGuard {
    binding: Binding,
    policy: Policy,
    state: State,
    observed: i64,
    terminal: Option<Abuse>,
}

impl SizeExtParamGuard {
    pub fn new(binding: Binding, policy: Policy, source: Source<'_>) -> Result<Self, Error> {
        if binding.tenant_id <= 0 || binding.session_id == 0 || binding.generation == Generation(0)
        {
            return Err(Error::InvalidBinding);
        }
        if let Source::Submission(user) = source {
            require_direct_user(binding, user)?;
        }
        if !(1..=MAX_MESSAGE as u64).contains(&policy.max_message_bytes)
            || !(policy.max_message_bytes..=MAX_TOTAL_BYTES).contains(&policy.max_session_bytes)
            || !(policy.max_message_bytes..=MAX_TOTAL_BYTES).contains(&policy.max_recipient_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            binding,
            policy,
            state: State::default(),
            observed: 0,
            terminal: None,
        })
    }

    /// Supply nondecreasing Unix seconds. A bad clock cannot hide abuse,
    /// advance the watermark, or commit any portion of an ordinary event.
    pub fn apply(&mut self, binding: Binding, event: Event<'_>, now: i64) -> Result<Usage, Error> {
        if binding != self.binding {
            return Err(Error::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(Error::Terminated(reason));
        }

        // Project on a copy so only the first terminal reason can be written
        // before time validation. Even a stale observation can end a session.
        let next = self.state.project(self.policy, event).map_err(|reason| {
            self.terminal = Some(reason);
            Error::Terminated(reason)
        })?;
        if now < self.observed || now > jiff::Timestamp::MAX.as_second() {
            return Err(Error::InvalidClock);
        }
        self.state = next;
        self.observed = now;
        Ok(next.usage)
    }
}

fn require_direct_user(binding: Binding, user: &UserPrincipal) -> Result<(), Error> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Error::InvalidBinding);
    }
    Ok(())
}

impl State {
    fn project(mut self, policy: Policy, event: Event<'_>) -> Result<Self, Abuse> {
        match event {
            Event::Terminate(reason) => return Err(reason),
            Event::Reset => self.message = None,
            Event::Mail(argument) => {
                let declared = declared_size(argument)?;
                if let Some(bytes) = declared {
                    if bytes > policy.max_message_bytes {
                        return Err(Abuse::MessageLimit);
                    }
                    // At least one recipient is needed. Estimates must fit
                    // but only actual payload consumes either budget.
                    self.usage.charge(policy, bytes, 1)?;
                }
                if self.message.is_some() {
                    return Err(Abuse::ProtocolViolation);
                }
                self.message = Some(Message {
                    declared,
                    recipients: 0,
                    received: 0,
                });
            }
            Event::Recipient => {
                let message = self.message.as_mut().ok_or(Abuse::ProtocolViolation)?;
                if message.received != 0 {
                    return Err(Abuse::ProtocolViolation);
                }
                message.recipients = message
                    .recipients
                    .checked_add(1)
                    .filter(|&n| n <= MAX_RECIPIENTS as u64)
                    .ok_or(Abuse::TooManyRecipients)?;
                if let Some(bytes) = message.declared {
                    self.usage.charge(policy, bytes, message.recipients)?;
                }
            }
            Event::Payload { bytes, last } => {
                let message = self.message.as_mut().ok_or(Abuse::ProtocolViolation)?;
                if message.recipients == 0 || (bytes == 0 && !last) {
                    return Err(Abuse::ProtocolViolation);
                }
                message.received = message.received.checked_add(bytes).ok_or(Abuse::Overflow)?;
                if message.received > message.declared.unwrap_or(policy.max_message_bytes) {
                    return Err(Abuse::MessageLimit);
                }
                self.usage = self.usage.charge(policy, bytes, message.recipients)?;
                if last {
                    self.message = None;
                }
            }
        }
        Ok(self)
    }
}

impl Usage {
    fn charge(self, policy: Policy, bytes: u64, recipients: u64) -> Result<Self, Abuse> {
        let copies = bytes.checked_mul(recipients).ok_or(Abuse::Overflow)?;
        let session_bytes = self
            .session_bytes
            .checked_add(bytes)
            .ok_or(Abuse::Overflow)?;
        let recipient_bytes = self
            .recipient_bytes
            .checked_add(copies)
            .ok_or(Abuse::Overflow)?;
        if session_bytes > policy.max_session_bytes {
            return Err(Abuse::SessionLimit);
        }
        if recipient_bytes > policy.max_recipient_bytes {
            return Err(Abuse::RecipientLimit);
        }
        Ok(Self {
            session_bytes,
            recipient_bytes,
        })
    }
}

fn declared_size(argument: &str) -> Result<Option<u64>, Abuse> {
    if argument.len() > MAX_ARGUMENT || argument.chars().any(forbidden) {
        return Err(Abuse::Syntax);
    }
    // Require a literal bracketed reverse path and single SP separators.
    // Envelope also accepts legacy paths and skips empty parameter fields.
    let (path, tail) = argument
        .split_once(':')
        .and_then(|(_, raw)| raw.strip_prefix('<'))
        .and_then(|raw| raw.split_once('>'))
        .ok_or(Abuse::Syntax)?;
    if path.len() > MAX_MAILBOX_BYTES || tail.ends_with(' ') || tail.contains("  ") {
        return Err(Abuse::Syntax);
    }
    // Share the listener's case-insensitive duplicate check, 1..=20 ASCII
    // digits, checked decimal parse and hard message cap. Drop all text here.
    Envelope::mail(argument)
        .map(|mail| mail.size.map(|n| n as u64))
        .map_err(|error| match error {
            envelope::Error::Syntax => Abuse::Syntax,
            envelope::Error::TooLarge => Abuse::MessageLimit,
        })
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use Event::{Mail, Payload, Recipient, Reset, Terminate};

    const BINDING: Binding = Binding {
        tenant_id: 2,
        session_id: 17,
        generation: Generation(3),
    };
    const POLICY: Policy = Policy {
        max_message_bytes: 10,
        max_session_bytes: 15,
        max_recipient_bytes: 24,
    };

    fn guard() -> Result<SizeExtParamGuard, Error> {
        SizeExtParamGuard::new(BINDING, POLICY, Source::Inbound)
    }

    fn start(argument: &str) -> Result<SizeExtParamGuard, Error> {
        let mut guard = guard()?;
        guard.apply(BINDING, Mail(argument), 5)?;
        guard.apply(BINDING, Recipient, 5)?;
        Ok(guard)
    }

    fn chunk(bytes: u64) -> Event<'static> {
        Payload { bytes, last: false }
    }

    fn last(bytes: u64) -> Event<'static> {
        Payload { bytes, last: true }
    }

    #[test]
    fn exact_decimal_width_case_and_parameter_boundaries() {
        assert_eq!(declared_size("FROM:<>"), Ok(None));
        assert_eq!(declared_size("FROM:<> size=0"), Ok(Some(0)));
        assert_eq!(
            declared_size("FrOm:<size=9@test.invalid> RET=FULL sIzE=00000000000000000010 SMTPUTF8"),
            Ok(Some(10))
        );
        assert_eq!(
            declared_size("FROM:<size=1@test.invalid> BODY=7BIT"),
            Ok(None)
        );
        assert_eq!(
            declared_size(&format!("FROM:<> SIZE={MAX_MESSAGE}")),
            Ok(Some(MAX_MESSAGE as u64))
        );
        for value in [
            "",
            "+1",
            "-0",
            " 1",
            "1 ",
            "1\t",
            "1.0",
            "1e3",
            "0xA",
            "１",
            "1\0",
            "000000000000000000000",
        ] {
            assert_eq!(
                declared_size(&format!("FROM:<> SIZE={value}")),
                Err(Abuse::Syntax)
            );
        }
        for value in [
            "157286401",
            "18446744073709551615",
            "18446744073709551616",
            "99999999999999999999",
        ] {
            assert_eq!(
                declared_size(&format!("FROM:<> SIZE={value}")),
                Err(Abuse::MessageLimit)
            );
        }
    }

    #[test]
    fn malformed_or_duplicate_parameters_close_even_with_invalid_time() -> Result<(), Error> {
        for argument in [
            "FROM:<> SIZE=0 size=0",
            "FROM:<> size=1 BODY=8BITMIME SiZe=2",
            "FROM:<> SIZE",
            "FROM:<> SIZE =2",
            "FROM:<> SIZE==2",
            "FROM:<>SIZE=2",
            "FROM:<>  SIZE=2",
            "FROM:<> SIZE=2  RET=HDRS",
            "FROM:<> SIZE=2\r\nRCPT TO:<hidden@test.invalid>",
            "FROM:<> SIZE=1\tSIZE=2",
            "FROM:<> XSIZE=1",
            "TO:<> SIZE=1",
            "FROM:sender@test.invalid SIZE=1",
        ] {
            let mut guard = guard()?;
            let error = Err(Error::Terminated(Abuse::Syntax));
            assert_eq!(guard.apply(BINDING, Mail(argument), -1), error);
            assert_eq!(guard.apply(BINDING, Reset, 1), error);
        }
        assert_eq!(
            declared_size(&"x".repeat(MAX_ARGUMENT + 1)),
            Err(Abuse::Syntax)
        );
        Ok(())
    }

    #[test]
    fn reject_invisible_characters_even_with_smtputf8() {
        assert_eq!(
            declared_size("FROM:<用户@test.invalid> SMTPUTF8 SIZE=2"),
            Ok(Some(2))
        );
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert_eq!(
                declared_size(&format!("FROM:<a{c}b@test.invalid> SMTPUTF8 SIZE=2")),
                Err(Abuse::Syntax)
            );
        }
    }

    #[test]
    fn reject_invalid_bindings_and_out_of_range_policy_without_clamping() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                session_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                SizeExtParamGuard::new(binding, POLICY, Source::Inbound).err(),
                Some(Error::InvalidBinding)
            );
        }
        for policy in [
            Policy {
                max_message_bytes: 0,
                ..POLICY
            },
            Policy {
                max_message_bytes: MAX_MESSAGE as u64 + 1,
                max_session_bytes: MAX_TOTAL_BYTES,
                max_recipient_bytes: MAX_TOTAL_BYTES,
            },
            Policy {
                max_session_bytes: 9,
                ..POLICY
            },
            Policy {
                max_recipient_bytes: 9,
                ..POLICY
            },
            Policy {
                max_session_bytes: MAX_TOTAL_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_recipient_bytes: u64::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                SizeExtParamGuard::new(BINDING, policy, Source::Inbound).err(),
                Some(Error::InvalidPolicy)
            );
        }
        let max = Policy {
            max_message_bytes: MAX_MESSAGE as u64,
            max_session_bytes: MAX_TOTAL_BYTES,
            max_recipient_bytes: MAX_TOTAL_BYTES,
        };
        assert!(SizeExtParamGuard::new(BINDING, max, Source::Inbound).is_ok());
    }

    #[test]
    fn estimates_are_checked_but_only_received_octets_are_charged() -> Result<(), Error> {
        let mut guard = start("FROM:<> SIZE=10")?;
        assert_eq!(guard.apply(BINDING, Recipient, 5)?, Usage::default());
        assert_eq!(
            guard.apply(BINDING, chunk(5), 6)?,
            Usage {
                session_bytes: 5,
                recipient_bytes: 10
            }
        );
        assert_eq!(
            guard.apply(BINDING, last(4), 6)?,
            Usage {
                session_bytes: 9,
                recipient_bytes: 18
            }
        );
        guard.apply(BINDING, Mail("FROM:<> SIZE=6"), 7)?;
        guard.apply(BINDING, Recipient, 7)?;
        let full = Usage {
            session_bytes: 15,
            recipient_bytes: 24,
        };
        assert_eq!(guard.apply(BINDING, last(6), 8)?, full);
        assert_eq!(guard.apply(BINDING, Reset, 8)?, full);
        assert_eq!(
            guard.apply(BINDING, Mail("FROM:<> SIZE=1"), 8),
            Err(Error::Terminated(Abuse::SessionLimit))
        );
        Ok(())
    }

    #[test]
    fn zero_and_absent_size_have_different_streaming_limits() -> Result<(), Error> {
        let mut guard = start("FROM:<> SIZE=0")?;
        assert_eq!(guard.apply(BINDING, last(0), 5)?, Usage::default());
        guard.apply(BINDING, Mail("FROM:<>"), 5)?;
        guard.apply(BINDING, Recipient, 5)?;
        assert_eq!(guard.apply(BINDING, last(10), 5)?.session_bytes, 10);
        for (argument, prefix) in [
            ("FROM:<> SIZE=0", 0),
            ("FROM:<> SIZE=3", 3),
            ("FROM:<>", 10),
        ] {
            let mut guard = start(argument)?;
            if prefix != 0 {
                guard.apply(BINDING, chunk(prefix), 5)?;
            }
            assert_eq!(
                guard.apply(BINDING, last(1), 4),
                Err(Error::Terminated(Abuse::MessageLimit))
            );
            assert_eq!(guard.state.usage.session_bytes, prefix);
            assert_eq!(guard.state.usage.recipient_bytes, prefix);
        }
        Ok(())
    }

    #[test]
    fn reset_does_not_refund_partial_payload_or_keep_old_recipients() -> Result<(), Error> {
        let mut guard = start("FROM:<> SIZE=10")?;
        guard.apply(BINDING, Recipient, 6)?;
        guard.apply(BINDING, chunk(9), 7)?;
        guard.apply(BINDING, Reset, 7)?;
        guard.apply(BINDING, Mail("FROM:<>"), 8)?;
        guard.apply(BINDING, Recipient, 8)?;
        assert_eq!(
            guard.apply(BINDING, last(6), 8)?,
            Usage {
                session_bytes: 15,
                recipient_bytes: 24
            }
        );
        guard.apply(BINDING, Mail("FROM:<>"), 9)?;
        guard.apply(BINDING, Recipient, 9)?;
        assert_eq!(
            guard.apply(BINDING, last(1), 9),
            Err(Error::Terminated(Abuse::SessionLimit))
        );
        Ok(())
    }

    #[test]
    fn fanout_is_cumulative_and_checked_at_mail_rcpt_and_payload() -> Result<(), Error> {
        for (argument, extra) in [
            ("FROM:<> SIZE=5", None),
            ("FROM:<> SIZE=3", Some(Recipient)),
            ("FROM:<>", Some(last(5))),
        ] {
            let mut guard = start("FROM:<> SIZE=10")?;
            guard.apply(BINDING, Recipient, 5)?;
            let previous = guard.apply(BINDING, last(10), 5)?;
            let event = if let Some(event) = extra {
                guard.apply(BINDING, Mail(argument), 5)?;
                guard.apply(BINDING, Recipient, 5)?;
                event
            } else {
                Mail(argument)
            };
            let error = Err(Error::Terminated(Abuse::RecipientLimit));
            assert_eq!(guard.apply(BINDING, event, i64::MAX), error);
            assert_eq!(guard.apply(BINDING, Reset, 6), error);
            assert_eq!(guard.state.usage, previous);
        }
        Ok(())
    }

    #[test]
    fn recipient_count_is_bounded_even_for_zero_bytes() -> Result<(), Error> {
        let mut guard = start("FROM:<> SIZE=0")?;
        for _ in 1..MAX_RECIPIENTS {
            guard.apply(BINDING, Recipient, 5)?;
        }
        assert_eq!(
            guard.apply(BINDING, Recipient, 5),
            Err(Error::Terminated(Abuse::TooManyRecipients))
        );
        Ok(())
    }

    #[test]
    fn overflow_cannot_wrap_or_commit_partial_totals() -> Result<(), Error> {
        let mut guard = start("FROM:<>")?;
        let before = guard.apply(BINDING, chunk(1), 5)?;
        assert_eq!(
            guard.apply(BINDING, last(u64::MAX), -1),
            Err(Error::Terminated(Abuse::Overflow))
        );
        assert_eq!(guard.state.usage, before);
        assert_eq!(
            Usage::default().charge(POLICY, u64::MAX, 2),
            Err(Abuse::Overflow)
        );
        for usage in [
            Usage {
                session_bytes: u64::MAX,
                recipient_bytes: 0,
            },
            Usage {
                session_bytes: 0,
                recipient_bytes: u64::MAX,
            },
        ] {
            assert_eq!(usage.charge(POLICY, 1, 1), Err(Abuse::Overflow));
        }
        Ok(())
    }

    #[test]
    fn binding_precedes_new_and_existing_terminal_evidence() -> Result<(), Error> {
        for other in [
            Binding {
                tenant_id: 1,
                ..BINDING
            },
            Binding {
                session_id: 18,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            for reason in [Abuse::MessageLimit, Abuse::ProtocolViolation] {
                let mut guard = guard()?;
                assert_eq!(
                    guard.apply(other, Terminate(reason), -1),
                    Err(Error::InvalidBinding)
                );
                guard.apply(BINDING, Mail("FROM:<>"), 2)?;
                let error = Err(Error::Terminated(reason));
                assert_eq!(guard.apply(BINDING, Terminate(reason), -1), error);
                assert_eq!(guard.apply(other, Reset, -1), Err(Error::InvalidBinding));
                assert_eq!(guard.apply(BINDING, Terminate(Abuse::Overflow), 3), error);
                assert_eq!(guard.apply(BINDING, Mail("invalid"), i64::MAX), error);
                assert_eq!(guard.apply(BINDING, Reset, 3), error);
            }
        }
        Ok(())
    }

    #[test]
    fn ordinary_clock_failures_neither_advance_nor_mutate() -> Result<(), Error> {
        let mut guard = start("FROM:<> SIZE=3")?;
        for now in [-1, 4, i64::MAX] {
            assert_eq!(guard.apply(BINDING, last(3), now), Err(Error::InvalidClock));
        }
        assert_eq!(
            guard.apply(BINDING, last(3), 5)?,
            Usage {
                session_bytes: 3,
                recipient_bytes: 3
            }
        );
        Ok(())
    }

    #[test]
    fn local_violations_latch_before_clock_or_sequence_can_mask_them() -> Result<(), Error> {
        let mut active = start("FROM:<>")?;
        let limit = Err(Error::Terminated(Abuse::MessageLimit));
        assert_eq!(active.apply(BINDING, Mail("FROM:<> SIZE=11"), 4), limit);
        assert_eq!(active.apply(BINDING, Reset, 5), limit);
        let error = Err(Error::Terminated(Abuse::ProtocolViolation));
        for event in [Recipient, last(1)] {
            let mut idle = guard()?;
            assert_eq!(idle.apply(BINDING, event, -1), error);
            assert_eq!(idle.apply(BINDING, Reset, 6), error);
        }
        let mut no_recipient = guard()?;
        no_recipient.apply(BINDING, Mail("FROM:<>"), 5)?;
        assert_eq!(no_recipient.apply(BINDING, last(0), 5), error);

        for event in [Recipient, Mail("FROM:<>"), chunk(0)] {
            let mut streaming = start("FROM:<>")?;
            streaming.apply(BINDING, chunk(1), 5)?;
            assert_eq!(streaming.apply(BINDING, event, -1), error);
            assert_eq!(streaming.apply(BINDING, Reset, 6), error);
        }
        Ok(())
    }

    #[test]
    fn diagnostics_only_contain_fixed_categories_and_counts() -> Result<(), Error> {
        let mut guard = guard()?;
        let ok = guard.apply(
            BINDING,
            Mail("FROM:<private@test.invalid> ENVID=confidential SIZE=2"),
            0,
        );
        let bad = guard.apply(
            BINDING,
            Mail("FROM:<> SIZE=1\r\nRCPT TO:<hidden@test.invalid>"),
            0,
        );
        assert_eq!(
            format!("{ok:?}"),
            "Ok(Usage { session_bytes: 0, recipient_bytes: 0 })"
        );
        assert_eq!(format!("{bad:?}"), "Err(Terminated(Syntax))");
        Ok(())
    }
}
