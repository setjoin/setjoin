//! RFC 3461 receipt policy for one accepted RCPT and one delivery event.
//! An error or suppression forbids a report. Apply the planner's loop checks
//! and the rate guard independently. Only the verified reverse-path can be
//! the destination. ENVID and ORCPT remain metadata in their original wire form.
#![forbid(unsafe_code)]

use crate::dsn_policy_gate::{self, DsnPolicyGate};
pub use crate::dsn_policy_gate::{Context, HeadersReason, Receipt, Suppression};
use crate::inbound::loop_breaker::LoopBreaker;

/// Safe to log without exposing addresses, identifiers or parameter text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Policy(dsn_policy_gate::Error),
    InvalidRecipient,
    InvalidEnvid,
    InvalidOrcpt,
    CrossDomainOrcpt,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DsnReceiptPolicyGuard {
    gate: DsnPolicyGate,
}

impl DsnReceiptPolicyGuard {
    /// Tighten the inclusive 64 KiB default for returning a complete message.
    pub fn new(max_full_bytes: usize) -> Result<Self, Error> {
        Ok(Self {
            gate: DsnPolicyGate::new(max_full_bytes).map_err(Error::Policy)?,
        })
    }

    /// Supply the bare accepted RCPT TO mailbox and the DSN-only parameter
    /// tails for MAIL and that RCPT. Use the measured message size in context.
    /// Only `Receipt::Full` permits returning a body, even if RET was FULL.
    pub fn evaluate(
        &self,
        context: Context<'_>,
        recipient: &str,
        mail: &str,
        rcpt: &str,
    ) -> Result<Receipt, Error> {
        let domain = mailbox_domain(recipient).ok_or(Error::InvalidRecipient)?;
        // The gate bounds both tails, checks syntax, duplicates and the
        // 100/500 wire-octet limits, then applies NOTIFY and RET. Check the
        // decoded metadata even when the provisional decision is suppression.
        let receipt = self
            .gate
            .evaluate(context, mail, rcpt)
            .map_err(Error::Policy)?;
        if let Some(id) = parameter(mail, "ENVID") {
            decode_xtext(id).ok_or(Error::InvalidEnvid)?;
        }
        if let Some(original) = parameter(rcpt, "ORCPT") {
            let (_, encoded) = original
                .split_once(';')
                .filter(|(kind, _)| kind.eq_ignore_ascii_case("rfc822"))
                .ok_or(Error::InvalidOrcpt)?;
            let address = decode_xtext(encoded).ok_or(Error::InvalidOrcpt)?;
            let original_domain = mailbox_domain(&address).ok_or(Error::InvalidOrcpt)?;
            // Allow aliases within the same domain. Subdomains are distinct.
            if !original_domain.eq_ignore_ascii_case(domain) {
                return Err(Error::CrossDomainOrcpt);
            }
        }
        Ok(receipt)
    }
}

// The shared parser keeps its fields private. Extract only from a validated
// tail and split before decoding, so escaped separators cannot add options.
fn parameter<'a>(tail: &'a str, key: &str) -> Option<&'a str> {
    tail.split(' ').find_map(|field| {
        let (name, value) = field.split_once('=')?;
        name.eq_ignore_ascii_case(key).then_some(value)
    })
}

// Each validated +HH expands to one octet. Reject malformed UTF-8 as well
// as invisible characters whose individual octets can pass the wire checks.
fn decode_xtext(value: &str) -> Option<String> {
    let mut decoded = Vec::new();
    decoded.try_reserve_exact(value.len()).ok()?;
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'+' {
            let pair = [bytes.next()?, bytes.next()?];
            u8::from_str_radix(std::str::from_utf8(&pair).ok()?, 16).ok()?
        } else {
            byte
        });
    }
    let text = String::from_utf8(decoded).ok()?;
    let forbidden = |c: char| {
        c.is_control()
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
            )
    };
    (!text.chars().any(forbidden)).then_some(text)
}

fn mailbox_domain(address: &str) -> Option<&str> {
    // Exclude the header wrappers and whitespace accepted by LoopBreaker.
    if address.len() > 254
        || address.starts_with('<')
        || address.trim_ascii() != address
        || LoopBreaker::default().check(&[], address).is_err()
    {
        return None;
    }
    let (_, domain) = address.split_once('@')?;
    // After the DNS label checks above, reqwest's HTTPS parser uses the
    // same host parser as url::Host::parse. Reject IPs and invalid A-labels.
    let url = reqwest::Url::parse(&format!("https://{domain}")).ok()?;
    (domain.contains('.') && url.domain()?.eq_ignore_ascii_case(domain)).then_some(domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsn_delivery_status::{Action, Origin, MAX_FULL_BODY_BYTES};
    use proptest::{prelude::*, test_runner::RngSeed};
    use std::fmt::Write;

    const TO: &str = "user@example.test";
    const FAILURE: Context<'static> = Context {
        origin: Origin::AcceptedVerifiedSender,
        original_sender: "sender@outbound.test",
        message_bytes: MAX_FULL_BODY_BYTES,
        bulk: false,
        action: Action::Failed,
    };

    fn escape(bytes: &[u8]) -> String {
        let mut encoded = String::new();
        for b in bytes {
            write!(encoded, "+{b:02X}").unwrap();
        }
        encoded
    }

    #[test]
    fn request_only_the_selected_events() {
        let guard = DsnReceiptPolicyGuard::default();
        for (rcpt, [failure, success, delay]) in [
            ("", [true, false, false]),
            ("NOTIFY=NeVeR", [false, false, false]),
            ("NOTIFY=FAILURE", [true, false, false]),
            ("notify=SUCCESS", [false, true, false]),
            ("NOTIFY=DELAY", [false, false, true]),
            ("NOTIFY=delay,success", [false, true, true]),
            ("NOTIFY=FAILURE,delay", [true, false, true]),
            ("NOTIFY=success,FAILURE", [true, true, false]),
            ("NOTIFY=Success,FAILURE,dElAy", [true, true, true]),
        ] {
            for (action, requested) in [
                (Action::Failed, failure),
                (Action::Delivered, success),
                (Action::Delayed, delay),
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
                assert_eq!(guard.evaluate(context, TO, "ret=FuLL", rcpt), Ok(expected));
            }
        }
    }

    #[test]
    fn full_requires_an_explicit_request_within_the_inclusive_limit() {
        for limit in [0, MAX_FULL_BODY_BYTES + 1, usize::MAX] {
            assert_eq!(
                DsnReceiptPolicyGuard::new(limit).err(),
                Some(Error::Policy(dsn_policy_gate::Error::InvalidLimit))
            );
        }
        for limit in [1, MAX_FULL_BODY_BYTES] {
            let guard = DsnReceiptPolicyGuard::new(limit).unwrap();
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
                assert_eq!(guard.evaluate(context, TO, "RET=FULL", ""), Ok(expected));
                for mail in ["", "RET=hdrs", "ENVID=RET+3DFULL"] {
                    assert_eq!(
                        guard.evaluate(context, TO, mail, ""),
                        Ok(Receipt::Headers(HeadersReason::RequestedOrDefault))
                    );
                }
            }
        }
    }

    #[test]
    fn reject_duplicate_misplaced_and_malformed_parameters() {
        let guard = DsnReceiptPolicyGuard::default();
        for mail in [
            "RET=",
            "RET=HEADERS",
            "RET=FULL ret=HDRS",
            "ENVID=a envid=b",
            "RET=FULL\tENVID=id",
            "RET=FULL  ENVID=id",
            "NOTIFY=NEVER",
            "ORCPT=rfc822;a@b.test",
        ] {
            assert_eq!(
                guard.evaluate(FAILURE, TO, mail, "NOTIFY=NEVER"),
                Err(Error::Policy(dsn_policy_gate::Error::InvalidMailParameters))
            );
        }
        for rcpt in [
            "NOTIFY=",
            "NOTIFY=NEVER,FAILURE",
            "NOTIFY=delay,never",
            "NOTIFY=never,never",
            "NOTIFY=success,SUCCESS",
            "NOTIFY=DELAY,",
            "NOTIFY=,FAILURE",
            "NOTIFY=success,,delay",
            "NOTIFY=BAD",
            "NOTIFY=delay notify=success",
            "RET=FULL",
            "ENVID=abc",
            "ORCPT=rfc822;a@example.test orcpt=rfc822;b@example.test",
        ] {
            assert_eq!(
                guard.evaluate(FAILURE, TO, "", rcpt),
                Err(Error::Policy(dsn_policy_gate::Error::InvalidRcptParameters))
            );
        }
    }

    #[test]
    fn only_verified_reverse_paths_can_receive_reports() {
        let guard = DsnReceiptPolicyGuard::default();
        for (original_sender, origin, reason) in [
            ("", FAILURE.origin, Suppression::NullSender),
            ("<>", FAILURE.origin, Suppression::NullSender),
            (
                FAILURE.original_sender,
                Origin::Rejected,
                Suppression::UnverifiedSender,
            ),
            (
                FAILURE.original_sender,
                Origin::Unverified,
                Suppression::UnverifiedSender,
            ),
        ] {
            let context = Context {
                original_sender,
                origin,
                ..FAILURE
            };
            assert_eq!(
                guard.evaluate(context, TO, "RET=FULL", "NOTIFY=FAILURE"),
                Ok(Receipt::Suppressed(reason))
            );
            assert_eq!(
                guard.evaluate(context, TO, "ENVID=+EF+BB+BF", "NOTIFY=NEVER"),
                Err(Error::InvalidEnvid)
            );
            assert_eq!(
                guard.evaluate(context, TO, "", "ORCPT=rfc822;x@outbound.test NOTIFY=NEVER"),
                Err(Error::CrossDomainOrcpt)
            );
        }
    }

    #[test]
    fn bind_decoded_orcpt_to_the_exact_recipient_domain_without_echoing_metadata() {
        let guard = DsnReceiptPolicyGuard::default();
        let mail = "ENVID=Private+20Id+3D+2B RET=FULL";
        let ok = guard.evaluate(
            FAILURE,
            TO,
            mail,
            "notify=failure orcpt=RFC822;Alias+2BTag+40EXAMPLE+2Etest",
        );
        assert_eq!(ok, Ok(Receipt::Full));
        assert_eq!(format!("{ok:?}"), "Ok(Full)");
        for other in [
            "outbound.test",
            "sub.example.test",
            "example.test.evil",
            "evilexample.test",
        ] {
            let rcpt = format!("ORCPT=rfc822;Private+40{}", escape(other.as_bytes()));
            let denied = guard.evaluate(FAILURE, TO, mail, &rcpt);
            assert_eq!(denied, Err(Error::CrossDomainOrcpt));
            assert_eq!(format!("{denied:?}"), "Err(CrossDomainOrcpt)");
        }
        for value in [
            "x;user@example.test",
            "rfc822;missing",
            "rfc822;x+40evil.test@example.test",
            "rfc822;x@example.test+3Bevil",
            "rfc822;+3Cx@example.test+3E",
            "rfc822;x@xn--a.test",
            "rfc822;x@0x7f.0x1",
            "rfc822;bad..atom@example.test",
        ] {
            let rcpt = format!("ORCPT={value}");
            assert_eq!(
                guard.evaluate(FAILURE, TO, "", &rcpt),
                Err(Error::InvalidOrcpt)
            );
        }
    }

    #[test]
    fn reject_invalid_mailboxes_even_without_orcpt() {
        let guard = DsnReceiptPolicyGuard::default();
        for address in [
            "",
            "<>",
            "<x@example.test>",
            " x@example.test",
            "x@example.test\t",
            "x\r\n@example.test",
            "x@localhost",
            "x@xn--a.test",
            "x@0x7f.0x1",
            "x@127.1",
            "x@bad..test",
            "x@example.test.",
            "x@a.test/b",
            "x\u{202e}@a.test",
        ] {
            assert_eq!(
                guard.evaluate(FAILURE, address, "", "NOTIFY=NEVER"),
                Err(Error::InvalidRecipient)
            );
        }
    }

    #[test]
    fn count_wire_octets_before_decoding_including_address_type() {
        let guard = DsnReceiptPolicyGuard::default();
        let mail = format!("ENVID=a{}", "+2B".repeat(33));
        let domain = format!(
            "{}.{}.{}.test",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(30)
        );
        let recipient = format!("r@{domain}");
        let encoded = escape(format!("@{domain}").as_bytes());
        let rcpt = format!("ORCPT=rfc822;a{encoded}");
        assert_eq!(mail.len(), "ENVID=".len() + 100);
        assert_eq!(rcpt.len(), "ORCPT=".len() + 500);
        assert_eq!(
            guard.evaluate(FAILURE, &recipient, &mail, &rcpt),
            Ok(Receipt::Headers(HeadersReason::RequestedOrDefault))
        );
        assert!(guard
            .evaluate(FAILURE, &recipient, &format!("{mail}x"), &rcpt)
            .is_err());
        let long = format!("ORCPT=rfc822;ab{encoded}");
        assert!(guard.evaluate(FAILURE, &recipient, &mail, &long).is_err());
    }

    #[test]
    fn reject_unsafe_wire_and_decoded_text_in_both_fields() {
        let guard = DsnReceiptPolicyGuard::default();
        let reject = |s: &str| {
            let mail = format!("ENVID={s}");
            let rcpt = format!("ORCPT=rfc822;x{s}@example.test");
            assert!(guard.evaluate(FAILURE, TO, &mail, "").is_err());
            assert!(guard.evaluate(FAILURE, TO, "", &rcpt).is_err());
        };
        for s in [
            "+", "+A", "+GG", "+2b", "a=b", "a b", "+FF", "+C0+AF", "+E2", "+0D+0A",
        ] {
            reject(s);
        }
        for ch in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain(['\u{00ad}', '\u{034f}', '\u{061c}', '\u{180e}', '\u{feff}'])
            .chain('\u{200b}'..='\u{200f}')
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2060}'..='\u{206f}')
            .chain(['\u{e0001}', '\u{e007f}'])
        {
            let raw = ch.to_string();
            reject(&raw);
            reject(&escape(raw.as_bytes()));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x3461_0052),
            ..ProptestConfig::default()
        })]

        #[test]
        fn escaped_aliases_cannot_change_the_domain(
            alias in "[a-zA-Z0-9+=]{1,64}",
            foreign in any::<bool>(),
        ) {
            let guard = DsnReceiptPolicyGuard::default();
            let domain = if foreign { "sub.example.test" } else { "Example.TEST" };
            let address = format!("{alias}@{domain}");
            let rcpt = format!("ORCPT=rfc822;{}", escape(address.as_bytes()));
            let result = guard.evaluate(FAILURE, TO, "RET=FULL", &rcpt);
            let expected = if foreign { Err(Error::CrossDomainOrcpt) } else { Ok(Receipt::Full) };
            prop_assert_eq!(result, expected);
        }
    }
}
