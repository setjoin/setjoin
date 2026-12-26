//! RFC 3461 return policy for one accepted RCPT and one delivery event.
//! Apply the most restrictive outcome across this gate, the DSN planner and
//! the rate guard. An error forbids a report. ORCPT never authorizes routing.
#![forbid(unsafe_code)]

use crate::dsn_delivery_status::{Action, MailOptions, Origin, RcptOptions, MAX_FULL_BODY_BYTES};
use crate::inbound::loop_breaker::LoopBreaker;

/// Trusted evidence for the same transaction as the supplied DSN parameters.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub origin: Origin,
    /// Bare original MAIL FROM mailbox, empty or <> for the null path.
    pub original_sender: &'a str,
    /// Measured size of the complete original message, including headers.
    /// Never use the peer's SIZE declaration.
    pub message_bytes: usize,
    /// Local bulk classification, independent of the peer's DSN options.
    pub bulk: bool,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidLimit,
    InvalidSender,
    InvalidMailParameters,
    InvalidRcptParameters,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suppression {
    NullSender,
    UnverifiedSender,
    Never,
    EventNotRequested,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadersReason {
    RequestedOrDefault,
    NonFailure,
    Bulk,
    Oversized,
}

/// Safe to log. Only Full permits inclusion of the original body.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Receipt {
    Suppressed(Suppression),
    Headers(HeadersReason),
    Full,
}

#[derive(Clone, Copy, Debug)]
pub struct DsnPolicyGate {
    max_full_bytes: usize,
}

impl Default for DsnPolicyGate {
    fn default() -> Self {
        Self {
            max_full_bytes: MAX_FULL_BODY_BYTES,
        }
    }
}

impl DsnPolicyGate {
    /// A local limit may tighten the planner's inclusive body ceiling.
    pub fn new(max_full_bytes: usize) -> Result<Self, Error> {
        if !(1..=MAX_FULL_BODY_BYTES).contains(&max_full_bytes) {
            return Err(Error::InvalidLimit);
        }
        Ok(Self { max_full_bytes })
    }

    /// Supply DSN-only parameter tails for MAIL and this RCPT, without a
    /// leading space or CRLF. Omitted options select FAILURE and HDRS.
    pub fn evaluate(&self, context: Context<'_>, mail: &str, rcpt: &str) -> Result<Receipt, Error> {
        let sender = context.original_sender;
        let null = matches!(sender, "" | "<>");
        if !null
            && (sender.len() > 254
                || sender.starts_with('<')
                || sender.trim_ascii() != sender
                || LoopBreaker::default().check(&[], sender).is_err()
                || !sender.split_once('@').is_some_and(|(_, domain)| {
                    // LoopBreaker enforces DNS label syntax. As in smime_policy_guard,
                    // use reqwest's url::Host parser to exclude IPs and invalid A-labels.
                    domain.contains('.')
                        && reqwest::Url::parse(&format!("https://{domain}"))
                            .is_ok_and(|url| url.domain().is_some())
                }))
        {
            return Err(Error::InvalidSender);
        }

        // Validate both commands even for suppressed events. The planner
        // bounds each tail before scanning, enforces the 100/500 wire octet
        // limits and rejects raw non-ASCII and escaped C0, DEL and C1 octets.
        // These include a byte of every UTF-8 bidi control and line separator.
        MailOptions::parse(mail).map_err(|_| Error::InvalidMailParameters)?;
        RcptOptions::parse(rcpt).map_err(|_| Error::InvalidRcptParameters)?;

        if null {
            return Ok(Receipt::Suppressed(Suppression::NullSender));
        }
        if context.origin != Origin::AcceptedVerifiedSender {
            return Ok(Receipt::Suppressed(Suppression::UnverifiedSender));
        }

        let notify = parameter(rcpt, "NOTIFY").unwrap_or("FAILURE");
        if notify.eq_ignore_ascii_case("NEVER") {
            return Ok(Receipt::Suppressed(Suppression::Never));
        }
        let event = match context.action {
            Action::Failed => "FAILURE",
            Action::Delayed => "DELAY",
            Action::Delivered | Action::Relayed | Action::Expanded => "SUCCESS",
        };
        if !notify
            .split(',')
            .any(|item| item.eq_ignore_ascii_case(event))
        {
            return Ok(Receipt::Suppressed(Suppression::EventNotRequested));
        }

        if !parameter(mail, "RET").is_some_and(|ret| ret.eq_ignore_ascii_case("FULL")) {
            return Ok(Receipt::Headers(HeadersReason::RequestedOrDefault));
        }
        // RFC 3461 RET applies to failure reports only.
        Ok(if context.action != Action::Failed {
            Receipt::Headers(HeadersReason::NonFailure)
        } else if context.bulk {
            Receipt::Headers(HeadersReason::Bulk)
        } else if context.message_bytes > self.max_full_bytes {
            Receipt::Headers(HeadersReason::Oversized)
        } else {
            Receipt::Full
        })
    }
}

// The planner keeps parsed fields private. Read only the requested keyword
// from an already validated tail, leaving all xtext opaque and untouched.
fn parameter<'a>(tail: &'a str, key: &str) -> Option<&'a str> {
    tail.split(' ').find_map(|field| {
        let (name, value) = field.split_once('=')?;
        name.eq_ignore_ascii_case(key).then_some(value)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAILURE: Context<'static> = Context {
        origin: Origin::AcceptedVerifiedSender,
        original_sender: "sender@example.test",
        message_bytes: MAX_FULL_BODY_BYTES,
        bulk: false,
        action: Action::Failed,
    };

    #[test]
    fn only_requested_failures_can_return_a_body() {
        let gate = DsnPolicyGate::default();
        for mail in ["", "RET=hDrS", "ENVID=Ab+3D"] {
            assert_eq!(
                gate.evaluate(FAILURE, mail, ""),
                Ok(Receipt::Headers(HeadersReason::RequestedOrDefault))
            );
        }
        for (rcpt, [failure, delay, success]) in [
            ("", [true, false, false]),
            ("NOTIFY=failure", [true, false, false]),
            ("NOTIFY=delay", [false, true, false]),
            ("NOTIFY=success", [false, false, true]),
            ("NOTIFY=failure,delay", [true, true, false]),
            ("NOTIFY=success,failure", [true, false, true]),
            ("NOTIFY=delay,success", [false, true, true]),
            ("notify=Delay,SUCCESS,failure", [true, true, true]),
            ("NOTIFY=NeVeR", [false, false, false]),
        ] {
            for (action, requested) in [
                (Action::Failed, failure),
                (Action::Delayed, delay),
                (Action::Delivered, success),
                (Action::Expanded, success),
                (Action::Relayed, success),
            ] {
                let context = Context { action, ..FAILURE };
                let expected = if rcpt == "NOTIFY=NeVeR" {
                    Receipt::Suppressed(Suppression::Never)
                } else if !requested {
                    Receipt::Suppressed(Suppression::EventNotRequested)
                } else if action == Action::Failed {
                    Receipt::Full
                } else {
                    Receipt::Headers(HeadersReason::NonFailure)
                };
                assert_eq!(
                    gate.evaluate(context, "rEt=FuLL", rcpt),
                    Ok(expected),
                    "{rcpt} {action:?}"
                );
            }
        }
    }

    #[test]
    fn bulk_and_size_independently_cap_full_at_headers() {
        for limit in [0, MAX_FULL_BODY_BYTES + 1, usize::MAX] {
            assert_eq!(DsnPolicyGate::new(limit).err(), Some(Error::InvalidLimit));
        }
        for limit in [1, MAX_FULL_BODY_BYTES] {
            let gate = DsnPolicyGate::new(limit).unwrap();
            for (message_bytes, bulk, expected) in [
                (limit, false, Receipt::Full),
                (limit, true, Receipt::Headers(HeadersReason::Bulk)),
                (limit + 1, false, Receipt::Headers(HeadersReason::Oversized)),
                (
                    usize::MAX,
                    false,
                    Receipt::Headers(HeadersReason::Oversized),
                ),
            ] {
                let context = Context {
                    message_bytes,
                    bulk,
                    ..FAILURE
                };
                assert_eq!(gate.evaluate(context, "RET=FULL", ""), Ok(expected));
            }
        }
    }

    #[test]
    fn validate_before_suppressing_and_never_redirect_to_orcpt() {
        let gate = DsnPolicyGate::default();
        let rcpt = "ORCPT=rfc822;other@example.test NOTIFY=FAILURE";
        for original_sender in ["", "<>"] {
            let context = Context {
                original_sender,
                ..FAILURE
            };
            assert_eq!(
                gate.evaluate(context, "RET=FULL", rcpt),
                Ok(Receipt::Suppressed(Suppression::NullSender))
            );
            assert_eq!(
                gate.evaluate(context, "RET=FULL", "NOTIFY=never,delay"),
                Err(Error::InvalidRcptParameters)
            );
        }
        for origin in [Origin::Rejected, Origin::Unverified] {
            let context = Context { origin, ..FAILURE };
            assert_eq!(
                gate.evaluate(context, "RET=FULL", rcpt),
                Ok(Receipt::Suppressed(Suppression::UnverifiedSender))
            );
            assert_eq!(
                gate.evaluate(context, "ENVID=+0D", "NOTIFY=NEVER"),
                Err(Error::InvalidMailParameters)
            );
        }
        for original_sender in ["<x@y>", " x@y", "x@y\r", "x\u{202e}@y", "invalid"] {
            let context = Context {
                original_sender,
                ..FAILURE
            };
            assert_eq!(
                gate.evaluate(context, "", "NOTIFY=NEVER"),
                Err(Error::InvalidSender)
            );
        }
    }

    #[test]
    fn sender_requires_a_multilabel_dns_name_even_when_suppressed() {
        let gate = DsnPolicyGate::default();
        for original_sender in [
            "a@127.0.0.1",
            "a@127.1",
            "a@0177.0.0.1",
            "a@0x7f.0x1",
            "a@2130706433",
            "a@localhost",
            "a@xn--a.test",
        ] {
            let context = Context {
                original_sender,
                ..FAILURE
            };
            for rcpt in ["", "NOTIFY=NEVER"] {
                assert_eq!(gate.evaluate(context, "", rcpt), Err(Error::InvalidSender));
            }
        }
        let context = Context {
            original_sender: "A@123.Example.test",
            ..FAILURE
        };
        assert_eq!(gate.evaluate(context, "RET=FULL", ""), Ok(Receipt::Full));
    }

    #[test]
    fn reject_malformed_duplicate_and_misplaced_parameters() {
        let gate = DsnPolicyGate::default();
        for mail in [
            "RET=",
            "RET=HEADERS",
            "RET=FULL ret=HDRS",
            "ENVID=a envid=b",
            "NOTIFY=FAILURE",
            "ORCPT=x;y",
            "RET=FULL\tENVID=x",
            "RET=FULL  ENVID=x",
            "UNKNOWN=value",
        ] {
            assert_eq!(
                gate.evaluate(FAILURE, mail, "NOTIFY=NEVER"),
                Err(Error::InvalidMailParameters)
            );
        }
        for rcpt in [
            "NOTIFY=",
            "NOTIFY=never,FAILURE",
            "NOTIFY=SUCCESS,never",
            "NOTIFY=delay,DELAY",
            "NOTIFY=success,,failure",
            "NOTIFY=FAILURE,",
            "NOTIFY=other",
            "NOTIFY=never notify=success",
            "NOTIFY=NEVER ORCPT=x;",
            "ORCPT=;x",
            "ORCPT=bad@type;x",
            "ORCPT=x",
            "ORCPT=x;y orcpt=x;y",
            "ENVID=id",
            "RET=FULL",
        ] {
            assert_eq!(
                gate.evaluate(FAILURE, "", rcpt),
                Err(Error::InvalidRcptParameters)
            );
        }
    }

    #[test]
    fn caps_count_encoded_octets_including_orcpt_type() {
        let gate = DsnPolicyGate::default();
        let mail = format!("ENVID=a{}", "+2B".repeat(33));
        let rcpt = format!("ORCPT=rfc822;b{}", "+3D".repeat(164));
        assert_eq!(
            gate.evaluate(FAILURE, &mail, &rcpt),
            Ok(Receipt::Headers(HeadersReason::RequestedOrDefault))
        );
        assert_eq!(
            gate.evaluate(FAILURE, &format!("{mail}x"), &rcpt),
            Err(Error::InvalidMailParameters)
        );
        assert_eq!(
            gate.evaluate(FAILURE, &mail, &format!("{rcpt}x")),
            Err(Error::InvalidRcptParameters)
        );
    }

    #[test]
    fn reject_unsafe_xtext_in_either_command() {
        let gate = DsnPolicyGate::default();
        let reject = |value: &str| {
            assert_eq!(
                gate.evaluate(FAILURE, &format!("ENVID={value}"), ""),
                Err(Error::InvalidMailParameters)
            );
            assert_eq!(
                gate.evaluate(FAILURE, "", &format!("ORCPT=rfc822;{value}")),
                Err(Error::InvalidRcptParameters)
            );
        };
        for value in ["", "+", "+A", "+GG", "+2b", "x=y", "a b", "x+0D+0Ay"] {
            reject(value);
        }
        for ch in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain(['\u{061c}', '\u{200e}', '\u{200f}'])
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}')
        {
            let raw = ch.to_string();
            reject(&raw);
            let mut escaped = String::new();
            for byte in raw.bytes() {
                use std::fmt::Write;
                write!(escaped, "+{byte:02X}").unwrap();
            }
            reject(&escaped);
        }
    }

    #[test]
    fn private_values_cannot_change_or_appear_in_receipts() {
        let gate = DsnPolicyGate::default();
        let context = Context {
            original_sender: "another@example.test",
            ..FAILURE
        };
        let result = gate.evaluate(
            context,
            "ENVID=Private+20Id+2B+3D RET=FULL",
            "ORCPT=RFC822;Private+2BTag@example.test NOTIFY=FAILURE",
        );
        assert_eq!(result, Ok(Receipt::Full));
        assert_eq!(result, gate.evaluate(FAILURE, "RET=FULL", ""));
        assert_eq!(format!("{result:?}"), "Ok(Full)");
        assert_eq!(
            gate.evaluate(context, "ENVID=RET+3DFULL", "ORCPT=x;NOTIFY+3DNEVER"),
            Ok(Receipt::Headers(HeadersReason::RequestedOrDefault))
        );
    }
}
