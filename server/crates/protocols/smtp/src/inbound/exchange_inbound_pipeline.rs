//! Offline evaluation for one inbound envelope recipient. The caller supplies
//! pristine MIME views, verified evidence and authorized transport actions.
//! Evaluate every recipient before committing. SMTP refusals never emit a DSN.
#![forbid(unsafe_code)]

use super::{
    disclaimer_stamp::{self, Body, Disclaimer, HeaderAction, Outcome, StampError},
    exchange_policy::{self, CryptoFloor, Request, TransportDecision},
    loop_breaker::{self, Assessment, LoopBreaker, Suppression},
};
use crate::{
    dsn_generator::{self, Action, Dsn, DsnError, DsnRequest, Recipient},
    receive_connector::ReceiveConnector,
    smime_policy,
    tnef_summary::{self, TnefError, TnefSummary},
};
use jiff::Timestamp;

pub struct InboundPolicy<'a> {
    pub loop_breaker: LoopBreaker,
    pub connectors: &'a [ReceiveConnector],
    /// Session state and original envelope totals before any edits.
    pub request: Request,
    pub rules: &'a [smime_policy::RemoteDomain<'a>],
    pub evidence: smime_policy::Evidence,
}

pub struct InboundMessage<'a> {
    /// Bare MAIL FROM mailbox, or "" / "<>" for a null reverse-path.
    pub sender: &'a str,
    /// Bare RCPT TO mailbox. Its domain selects the crypto policy.
    pub recipient: &'a str,
    /// Unfolded fields in wire order, including duplicates, before the local hop.
    pub headers: Vec<(String, String)>,
    pub body: Body<'a>,
    /// Transfer-decoded winmail.dat, when present.
    pub tnef: Option<&'a [u8]>,
}

/// A final delivery failure after acceptance. Use the envelope's NOTIFY
/// selection and an explicit timestamp so a replay produces the same report.
pub struct DeliveryFailure<'a> {
    pub notify_failure: bool,
    pub reporting_mta: &'a str,
    pub date: Timestamp,
    pub status: &'a str,
    pub diagnostic: Option<&'a str>,
    /// Pristine DATA for a filtered header excerpt, or empty to omit it.
    pub original_message: &'a [u8],
}

pub enum Disposition<'a> {
    Deliver {
        headers: Vec<(String, String)>,
        body: Body<'a>,
    },
    /// A suppressed notification is still a failed delivery.
    Failed { dsn: Option<Dsn> },
}

pub struct InboundPlan<'a> {
    pub connector_id: u64,
    /// Effective suppression combines incoming fields, null path and policy.
    pub assessment: Assessment,
    pub tnef: Option<TnefSummary>,
    pub disclaimer: Option<Outcome>,
    pub disposition: Disposition<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    Loop(loop_breaker::Rejection),
    Policy(exchange_policy::Refusal<smime_policy::Rejection>),
    Tnef(TnefError),
    Stamp(StampError),
    Dsn(DsnError),
}

/// The first failure stops evaluation. Edits are owned until every action
/// succeeds. Only an explicit post-acceptance failure can produce a bounce.
pub fn evaluate_inbound<'a>(
    policy: InboundPolicy<'_>,
    transport_rule: impl FnOnce(u64) -> TransportDecision,
    mut message: InboundMessage<'a>,
    disclaimer: Option<Disclaimer<'_>>,
    header_actions: &[HeaderAction<'_>],
    failure: Option<DeliveryFailure<'_>>,
) -> Result<InboundPlan<'a>, Rejection> {
    let fields: Vec<_> = message
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let mut assessment = policy
        .loop_breaker
        .check(&fields, message.recipient)
        .map_err(Rejection::Loop)?;
    let recipient = message.recipient;
    let (_, domain) = recipient
        .split_once('@')
        .filter(|_| recipient.trim() == recipient && !recipient.starts_with('<'))
        .ok_or(Rejection::Loop(loop_breaker::Rejection::InvalidRecipient))?;
    let mut evidence = policy.evidence;
    if !policy.request.tls_active {
        evidence.tls = None;
    }
    let admission = exchange_policy::admit(
        policy.connectors,
        policy.request,
        CryptoFloor {
            domain,
            rules: policy.rules,
            evidence,
            evaluate: smime_policy::evaluate,
        },
        transport_rule,
    )
    .map_err(Rejection::Policy)?;
    assessment.suppress.oof |= admission.suppress_oof;
    if matches!(message.sender, "" | "<>") {
        assessment.suppress = Suppression {
            auto_reply: true,
            oof: true,
            delivery_report: true,
            non_delivery_report: true,
        };
    }

    let tnef = message
        .tnef
        .map(tnef_summary::parse)
        .transpose()
        .map_err(Rejection::Tnef)?;
    let disclaimer = disclaimer
        .map(|rule| disclaimer_stamp::apply_disclaimer(&mut message.body, rule))
        .transpose()
        .map_err(Rejection::Stamp)?;
    if !header_actions.is_empty() {
        disclaimer_stamp::apply_headers(&mut message.headers, header_actions)
            .map_err(Rejection::Stamp)?;
    }

    let disposition = match failure {
        None => Disposition::Deliver {
            headers: message.headers,
            body: message.body,
        },
        Some(failure) => {
            let dsn = if failure.notify_failure && !assessment.suppress.non_delivery_report {
                Some(bounce(message.sender, recipient, failure).map_err(Rejection::Dsn)?)
            } else {
                None
            };
            Disposition::Failed { dsn }
        }
    };
    Ok(InboundPlan {
        connector_id: admission.connector_id,
        assessment,
        tnef,
        disclaimer,
        disposition,
    })
}

fn bounce(sender: &str, recipient: &str, failure: DeliveryFailure<'_>) -> Result<Dsn, DsnError> {
    dsn_generator::build_dsn(&DsnRequest {
        original_sender: sender,
        reporting_mta: failure.reporting_mta,
        date: failure.date,
        recipients: &[Recipient {
            final_recipient: recipient,
            action: Action::Failed,
            status: failure.status,
            remote_mta: None,
            diagnostic: failure.diagnostic,
        }],
        original_message: failure.original_message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbound::disclaimer_stamp::{Fallback, Placement};
    use std::time::Duration;

    const RULE: smime_policy::RemoteDomain<'_> = smime_policy::RemoteDomain {
        pattern: "example.test",
        policy: smime_policy::Policy {
            require_signature: false,
            require_encryption: false,
            require_tls: false,
            strict_revocation: true,
        },
    };
    const NOTICE: Disclaimer<'_> = Disclaimer {
        rule_id: 7,
        text: "External",
        placement: Placement::Prepend,
        fallback: Fallback::Reject,
    };
    const TAG: HeaderAction<'_> = HeaderAction::Set {
        name: "X-Review",
        value: "checked",
    };
    // TNEF signature, legacy key and a checksummed attTnefVersion.
    const TNEF: &[u8] = &[
        0x78, 0x9f, 0x3e, 0x22, 0x34, 0x12, 1, 6, 0x90, 6, 0, 4, 0, 0, 0, 0, 0, 1, 0, 1, 0,
    ];

    fn connector() -> ReceiveConnector {
        ReceiveConnector {
            id: 9,
            remote_ip_ranges: vec!["192.0.2.0/24".parse().unwrap()],
            auth_mechanisms: Default::default(),
            max_message_bytes: Some(1024),
            max_recipients: Some(2),
            messages_per_minute: None,
            tarpit_interval: Duration::from_secs(5),
        }
    }

    fn policy(connectors: &[ReceiveConnector]) -> InboundPolicy<'_> {
        InboundPolicy {
            loop_breaker: LoopBreaker::default(),
            connectors,
            request: Request {
                peer: "192.0.2.1".parse().unwrap(),
                tls_active: false,
                mechanism: None,
                authenticated: false,
                message_bytes: 1024,
                recipients: 1,
                accepted_last_minute: 0,
            },
            rules: &[RULE],
            evidence: Default::default(),
        }
    }

    fn message() -> InboundMessage<'static> {
        InboundMessage {
            sender: "sender@outside.test",
            recipient: "user@example.test",
            headers: vec![
                ("Received".into(), "from outside.test".into()),
                ("X-Auto-Response-Suppress".into(), "DR".into()),
            ],
            body: Body::PlainText("Hello".into()),
            tnef: Some(TNEF),
        }
    }

    fn failure() -> DeliveryFailure<'static> {
        DeliveryFailure {
            notify_failure: true,
            reporting_mta: "mx.example.test",
            date: Timestamp::UNIX_EPOCH,
            status: "5.1.1",
            diagnostic: Some("550 5.1.1 Unknown mailbox"),
            original_message: b"Subject: Test\r\nBcc: hidden@example.test\r\n\r\nprivate",
        }
    }

    #[test]
    fn delivery_combines_suppression_inspects_tnef_and_replays_edits_once() {
        let evaluate = |message| {
            evaluate_inbound(
                policy(&[connector()]),
                |id| {
                    assert_eq!(id, 9);
                    TransportDecision::SuppressOof
                },
                message,
                Some(NOTICE),
                &[TAG],
                None,
            )
            .unwrap()
        };
        let mut input = message();
        for expected in [Outcome::Stamped, Outcome::AlreadyStamped] {
            let plan = evaluate(input);
            assert_eq!(plan.connector_id, 9);
            assert_eq!(plan.assessment.hop_count, 1);
            assert!(plan.assessment.suppress.oof);
            assert!(plan.assessment.suppress.delivery_report);
            assert!(!plan.assessment.suppress.non_delivery_report);
            assert_eq!(plan.tnef.unwrap().legacy_key, 0x1234);
            assert_eq!(plan.disclaimer, Some(expected));
            let Disposition::Deliver { headers, body } = plan.disposition else {
                panic!("expected delivery");
            };
            assert_eq!(headers.len(), 3);
            assert_eq!(headers.last(), Some(&("X-Review".into(), "checked".into())));
            assert!(
                matches!(&body, Body::PlainText(text) if text == "[setjoin-disclaimer:7]\r\nExternal\r\nHello")
            );
            input = InboundMessage {
                headers,
                body,
                ..message()
            };
        }
    }

    #[test]
    fn first_refusal_wins_before_transport_or_content_evaluation() {
        let mut input = message();
        input
            .headers
            .push(("X-Loop".into(), input.recipient.into()));
        assert_eq!(
            evaluate_inbound(
                policy(&[]),
                |_| unreachable!(),
                input,
                None,
                &[],
                Some(failure())
            )
            .err(),
            Some(Rejection::Loop(loop_breaker::Rejection::XLoopCycle))
        );

        let mut input = message();
        input.recipient = "user@uncovered.test";
        input.tnef = Some(b"bad");
        assert_eq!(
            evaluate_inbound(
                policy(&[connector()]),
                |_| unreachable!(),
                input,
                None,
                &[],
                None
            )
            .err(),
            Some(Rejection::Policy(exchange_policy::Refusal {
                connector_id: Some(9),
                reason: exchange_policy::Rejection::Crypto(
                    smime_policy::Rejection::NoMatchingPolicy
                ),
                tarpit_delay: Duration::from_secs(5),
            }))
        );
    }

    #[test]
    fn tls_evidence_cannot_satisfy_a_floor_on_a_plaintext_session() {
        let connectors = [connector()];
        let mut policy = policy(&connectors);
        let mut rule = RULE;
        rule.policy.require_tls = true;
        policy.rules = std::slice::from_ref(&rule);
        policy.evidence.tls = Some(smime_policy::Tls {
            peer: smime_policy::Certificate {
                verified: true,
                key: smime_policy::PublicKey::P256,
                signature_digest: smime_policy::Digest::Sha256,
                revocation: smime_policy::Revocation::Valid,
            },
            suite: 0x1302,
        });
        assert!(matches!(
            evaluate_inbound(policy, |_| unreachable!(), message(), None, &[], None),
            Err(Rejection::Policy(exchange_policy::Refusal {
                reason: exchange_policy::Rejection::Crypto(smime_policy::Rejection::Missing(
                    smime_policy::Layer::Tls
                )),
                ..
            }))
        ));
    }

    #[test]
    fn transport_tnef_disclaimer_headers_and_dsn_fail_in_order() {
        let protected = HeaderAction::Remove { name: "Received" };
        let check = |decision, tnef, body, actions: &[HeaderAction<'_>]| {
            evaluate_inbound(
                policy(&[connector()]),
                |_| decision,
                InboundMessage {
                    tnef,
                    body,
                    ..message()
                },
                Some(NOTICE),
                actions,
                Some(DeliveryFailure {
                    status: "2.0.0",
                    ..failure()
                }),
            )
            .err()
        };
        let bad = Some(b"bad!".as_slice());
        let signed = || Body::Signed(b"signed");
        let allow = TransportDecision::Allow;
        assert!(matches!(
            check(TransportDecision::Reject, bad, signed(), &[protected]),
            Some(Rejection::Policy(exchange_policy::Refusal {
                reason: exchange_policy::Rejection::TransportRejected,
                ..
            }))
        ));
        assert_eq!(
            check(allow, bad, signed(), &[protected]),
            Some(Rejection::Tnef(TnefError::BadSignature))
        );
        assert_eq!(
            check(allow, None, signed(), &[protected]),
            Some(Rejection::Stamp(StampError::Rejected))
        );
        assert_eq!(
            check(allow, None, message().body, &[TAG, protected]),
            Some(Rejection::Stamp(StampError::ProtectedHeader))
        );
        assert_eq!(
            check(allow, None, message().body, &[TAG]),
            Some(Rejection::Dsn(DsnError::InvalidStatus))
        );
    }

    #[test]
    fn failed_delivery_bounces_only_to_envelope_sender_and_replays_identically() {
        let report = || {
            let plan = evaluate_inbound(
                policy(&[connector()]),
                |_| TransportDecision::Allow,
                message(),
                Some(NOTICE),
                &[TAG],
                Some(failure()),
            )
            .unwrap();
            assert!(plan.tnef.is_some());
            assert_eq!(plan.disclaimer, Some(Outcome::Stamped));
            let Disposition::Failed { dsn: Some(dsn) } = plan.disposition else {
                panic!("expected a failure report despite DR suppression");
            };
            dsn
        };
        let dsn = report();
        assert_eq!(dsn.reverse_path(), "<>");
        assert_eq!(dsn.mail_from(), "");
        assert_eq!(dsn.rcpt_to(), "sender@outside.test");
        assert_eq!(dsn.message(), report().message());
        let wire = std::str::from_utf8(dsn.message()).unwrap();
        assert!(wire.contains("\r\nAuto-Submitted: auto-replied\r\n"));
        assert!(wire.contains(
            "Final-Recipient: rfc822; user@example.test\r\nAction: failed\r\nStatus: 5.1.1\r\n"
        ));
        assert!(wire.contains("Subject: Test\r\n"));
        for excluded in ["Return-Path:", "hidden@", "private", "X-Review", "External"] {
            assert!(!wire.contains(excluded));
        }
    }

    #[test]
    fn null_paths_automatic_mail_ndr_and_notify_suppress_only_the_bounce() {
        for (sender, name, value, notify_failure) in [
            ("", "Subject", "Test", true),
            ("<>", "Subject", "Test", true),
            (message().sender, "Auto-Submitted", "auto-replied", true),
            (message().sender, "X-Auto-Response-Suppress", "NDR", true),
            (message().sender, "Subject", "Test", false),
        ] {
            let mut input = InboundMessage {
                sender,
                tnef: None,
                ..message()
            };
            input.headers.push((name.into(), value.into()));
            let plan = evaluate_inbound(
                policy(&[connector()]),
                |_| TransportDecision::Allow,
                input,
                None,
                &[],
                Some(DeliveryFailure {
                    notify_failure,
                    reporting_mta: "invalid mta",
                    ..failure()
                }),
            )
            .unwrap();
            assert!(matches!(
                plan.disposition,
                Disposition::Failed { dsn: None }
            ));
        }
    }
}
