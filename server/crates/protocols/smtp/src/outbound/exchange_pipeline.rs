//! Per-recipient preflight before SMTP transmission. The caller supplies trusted
//! message classifications, the journal decision and evidence for this session.
//! Independent transport requirements still apply. No delivery or storage I/O.

#![forbid(unsafe_code)]

use super::connector_policy::{
    remote_domain_policy, select_connector, AllowedOofType, MinimumSecurity, PolicyError,
    RemoteDomainPolicy, SendConnector, TransportEvidence,
};
use setjoin_mime::journal_envelope::{
    build_journal_envelope, JournalEnvelope, JournalError, Recipient,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageKind {
    Ordinary,
    ExternalOof,
    InternalOof,
    LegacyOof,
    /// Automatic rule reply, distinct from an out-of-office response.
    AutoReply,
    DeliveryReport,
    NonDeliveryReport,
}

pub struct OutboundMessage<'a> {
    /// Bare SMTP recipient path, including the local part.
    pub recipient: &'a str,
    /// Final message bytes used for both the connector limit and the journal.
    pub bytes: &'a [u8],
    pub kind: MessageKind,
    pub auto_forwarded: bool,
    pub has_tnef: bool,
}

/// A required journal cannot be requested without the transport envelope.
pub enum Journaling<'a> {
    NotRequired,
    Required(&'a JournalEnvelope<'a>),
}

pub struct OutboundPlan<'a> {
    pub connector: &'a SendConnector,
    pub remote_domain: &'a RemoteDomainPolicy,
    /// Confidential MIME report for the archive only. Never append to SMTP DATA.
    pub journal_report: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidRecipient,
    Policy(PolicyError),
    InsufficientSecurity(MinimumSecurity),
    MessageKindDenied(MessageKind),
    AutoForwardDenied,
    TnefDenied,
    Journal(JournalError),
    RecipientMissingFromJournal,
}

fn check_remote(
    message: &OutboundMessage<'_>,
    policy: &RemoteDomainPolicy,
) -> Result<(), Rejection> {
    use AllowedOofType::{External, ExternalLegacy, InternalOnly};
    let allowed = match message.kind {
        MessageKind::Ordinary => true,
        MessageKind::ExternalOof => matches!(policy.allowed_oof_type, External | ExternalLegacy),
        MessageKind::InternalOof => policy.allowed_oof_type == InternalOnly,
        MessageKind::LegacyOof => policy.allowed_oof_type == ExternalLegacy,
        MessageKind::AutoReply => policy.auto_reply_enabled,
        MessageKind::DeliveryReport => policy.delivery_report_enabled,
        MessageKind::NonDeliveryReport => policy.ndr_enabled,
    };
    if !allowed {
        return Err(Rejection::MessageKindDenied(message.kind));
    }
    if message.auto_forwarded && !policy.auto_forward_enabled {
        return Err(Rejection::AutoForwardDenied);
    }
    if message.has_tnef && !policy.tnef_enabled {
        return Err(Rejection::TnefDenied);
    }
    Ok(())
}

fn journal_covers(envelope: &JournalEnvelope<'_>, local: &str, domain: &str) -> bool {
    let matches = |address: &str| {
        address
            .rsplit_once('@')
            .is_some_and(|(user, host)| user == local && host.eq_ignore_ascii_case(domain))
    };
    envelope
        .recipients
        .iter()
        .any(|recipient| match *recipient {
            Recipient::To(a) | Recipient::Cc(a) | Recipient::Bcc(a) => matches(a),
        })
        || envelope.expanded.iter().any(|entry| matches(entry.member))
}

/// Resolve one route and one complete remote policy. A denial never retries
/// with a less specific match. Only an approved delivery can produce a report.
pub fn plan_outbound<'a>(
    connectors: &'a [SendConnector],
    remote_domains: &'a [RemoteDomainPolicy],
    message: &OutboundMessage<'_>,
    evidence: TransportEvidence,
    journaling: Journaling<'_>,
) -> Result<OutboundPlan<'a>, Rejection> {
    let recipient = message.recipient;
    if recipient.len() > 254
        || recipient.trim() != recipient
        || recipient.contains(char::is_control)
        || setjoin_mime::parse_address(format!("<{recipient}>").as_bytes()).is_err()
    {
        return Err(Rejection::InvalidRecipient);
    }
    let (local, domain) = recipient
        .rsplit_once('@')
        .ok_or(Rejection::InvalidRecipient)?;
    let connector = select_connector(connectors, domain, message.bytes.len() as u64)
        .map_err(Rejection::Policy)?;
    if !connector.minimum_security.allows(evidence) {
        return Err(Rejection::InsufficientSecurity(connector.minimum_security));
    }
    let remote_domain = remote_domain_policy(remote_domains, domain).map_err(Rejection::Policy)?;
    check_remote(message, remote_domain)?;
    let journal_report = match journaling {
        Journaling::NotRequired => None,
        Journaling::Required(envelope) => {
            let report =
                build_journal_envelope(envelope, message.bytes).map_err(Rejection::Journal)?;
            if !journal_covers(envelope, local, domain) {
                return Err(Rejection::RecipientMissingFromJournal);
            }
            Some(report)
        }
    };
    Ok(OutboundPlan {
        connector,
        remote_domain,
        journal_report,
    })
}

#[cfg(test)]
mod tests {
    use super::super::connector_policy::{AddressSpace, RoutingTarget};
    use super::*;
    use setjoin_mime::journal_envelope::{parse_journal_envelope, Expansion};

    const TLS: TransportEvidence = TransportEvidence::Tls {
        dane_verified: false,
        mta_sts_enforced: false,
    };

    fn message() -> OutboundMessage<'static> {
        OutboundMessage {
            recipient: "Lee@MAIL.example.test",
            bytes: b"Subject: test\r\n\r\noriginal\0\xff",
            kind: MessageKind::Ordinary,
            auto_forwarded: false,
            has_tnef: false,
        }
    }

    fn connector(pattern: &str, minimum_security: MinimumSecurity) -> SendConnector {
        SendConnector {
            name: pattern.into(),
            enabled: true,
            address_spaces: vec![AddressSpace {
                pattern: pattern.into(),
                cost: 1,
            }],
            target: RoutingTarget::DirectMx,
            minimum_security,
            max_message_bytes: 1024,
        }
    }

    fn policy(domain: &str) -> RemoteDomainPolicy {
        RemoteDomainPolicy {
            domain: domain.into(),
            allowed_oof_type: AllowedOofType::None,
            auto_forward_enabled: false,
            auto_reply_enabled: false,
            tnef_enabled: false,
            delivery_report_enabled: false,
            ndr_enabled: false,
        }
    }

    #[test]
    fn winner_requires_its_own_proof_and_size_limit() {
        use MinimumSecurity::{Dane, MtaSts, Opportunistic, RequiredTls};
        let dane = TransportEvidence::Tls {
            dane_verified: true,
            mta_sts_enforced: false,
        };
        let sts = TransportEvidence::Tls {
            dane_verified: false,
            mta_sts_enforced: true,
        };
        let policies = [policy("*"), policy("*.example.test")];
        let msg = message();
        for (floor, proof, insufficient) in [
            (Dane, dane, sts),
            (MtaSts, sts, dane),
            (RequiredTls, TLS, TransportEvidence::Plaintext),
        ] {
            let mut winner = connector("mail.example.test", floor);
            winner.max_message_bytes = msg.bytes.len() as u64;
            let mut routes = [connector("*", Opportunistic), winner];
            let plan = |evidence| {
                plan_outbound(&routes, &policies, &msg, evidence, Journaling::NotRequired)
            };
            assert_eq!(
                plan(insufficient).err(),
                Some(Rejection::InsufficientSecurity(floor))
            );
            let approved = plan(proof).unwrap();
            assert_eq!(approved.connector, &routes[1]);
            assert_eq!(approved.remote_domain, &policies[1]);
            assert!(approved.journal_report.is_none());
            routes[1].max_message_bytes -= 1;
            assert_eq!(
                plan_outbound(&routes, &policies, &msg, proof, Journaling::NotRequired).err(),
                Some(Rejection::Policy(PolicyError::MessageTooLarge))
            );
        }
    }

    #[test]
    fn invalid_recipient_or_incomplete_policy_never_yields_a_plan() {
        let routes = [connector("*", MinimumSecurity::RequiredTls)];
        let policies = [policy("*"), policy("*")];
        let mut msg = message();
        let reject = |routes: &[SendConnector],
                      policies: &[RemoteDomainPolicy],
                      msg: &OutboundMessage<'_>| {
            plan_outbound(routes, policies, msg, TLS, Journaling::NotRequired).err()
        };
        assert_eq!(
            reject(&[], &policies, &msg),
            Some(Rejection::Policy(PolicyError::NoConnector))
        );
        assert_eq!(
            reject(&routes, &[], &msg),
            Some(Rejection::Policy(PolicyError::NoRemoteDomain))
        );
        assert_eq!(
            reject(&routes, &policies, &msg),
            Some(Rejection::Policy(PolicyError::DuplicateRemoteDomain))
        );
        msg.recipient = "Lee@a.test\r\nBcc: other@b.test";
        assert_eq!(
            reject(&routes, &policies, &msg),
            Some(Rejection::InvalidRecipient)
        );
    }

    #[test]
    fn oof_permissions_distinguish_audience_and_legacy_replies() {
        use AllowedOofType::{External, ExternalLegacy, InternalOnly};
        use MessageKind::{ExternalOof, InternalOof, LegacyOof};
        let mut remote = policy("*");
        remote.auto_reply_enabled = true;
        for (setting, expected) in [
            (AllowedOofType::None, [false, false, false]),
            (External, [true, false, false]),
            (InternalOnly, [false, true, false]),
            (ExternalLegacy, [true, false, true]),
        ] {
            remote.allowed_oof_type = setting;
            for (kind, allowed) in [ExternalOof, InternalOof, LegacyOof]
                .into_iter()
                .zip(expected)
            {
                let msg = OutboundMessage { kind, ..message() };
                assert_eq!(
                    check_remote(&msg, &remote).err(),
                    (!allowed).then_some(Rejection::MessageKindDenied(kind))
                );
            }
        }
    }

    #[test]
    fn forwarding_and_tnef_are_independent_of_kind_and_broader_permissions() {
        let routes = [connector("*", MinimumSecurity::RequiredTls)];
        let default = RemoteDomainPolicy {
            auto_forward_enabled: true,
            tnef_enabled: true,
            auto_reply_enabled: true,
            delivery_report_enabled: true,
            ndr_enabled: true,
            ..policy("*")
        };
        let mut exact = policy("mail.example.test");
        for kind in [
            MessageKind::AutoReply,
            MessageKind::DeliveryReport,
            MessageKind::NonDeliveryReport,
        ] {
            let msg = OutboundMessage { kind, ..message() };
            assert_eq!(
                check_remote(&msg, &exact),
                Err(Rejection::MessageKindDenied(kind))
            );
            assert_eq!(check_remote(&msg, &default), Ok(()));
        }
        let msg = OutboundMessage {
            auto_forwarded: true,
            has_tnef: true,
            ..message()
        };
        let reject = |remote| {
            plan_outbound(
                &routes,
                &[default.clone(), remote],
                &msg,
                TLS,
                Journaling::NotRequired,
            )
            .err()
        };
        assert_eq!(reject(exact.clone()), Some(Rejection::AutoForwardDenied));
        exact.auto_forward_enabled = true;
        assert_eq!(reject(exact.clone()), Some(Rejection::TnefDenied));
        exact.tnef_enabled = true;
        assert_eq!(reject(exact), None);
    }

    #[test]
    fn required_report_preserves_blind_recipients_expansions_and_original_bytes() {
        let routes = [connector("*", MinimumSecurity::RequiredTls)];
        let policies = [policy("*")];
        let msg = message();
        let mut envelope = JournalEnvelope {
            sender: "author@example.test",
            message_id: "<id@example.test>",
            recipients: vec![Recipient::Bcc("Lee@mail.example.test")],
            expanded: vec![Expansion {
                list: "team",
                member: "member@example.test",
            }],
            on_behalf_of: Some("team@example.test"),
            timestamp_unix: 1234567890,
        };
        let plan = |envelope: &JournalEnvelope<'_>| {
            plan_outbound(
                &routes,
                &policies,
                &msg,
                TLS,
                Journaling::Required(envelope),
            )
        };
        let report = plan(&envelope).unwrap().journal_report.unwrap();
        let (metadata, original) = parse_journal_envelope(&report).unwrap();
        assert_eq!(metadata, envelope);
        assert_eq!(original, msg.bytes);
        assert_eq!(plan(&envelope).unwrap().journal_report, Some(report));

        envelope.recipients = vec![Recipient::To("lee@mail.example.test")];
        assert_eq!(
            plan(&envelope).err(),
            Some(Rejection::RecipientMissingFromJournal)
        );
        envelope.expanded[0].member = msg.recipient;
        assert!(plan(&envelope).is_ok());
        envelope.message_id = "invalid";
        assert_eq!(
            plan(&envelope).err(),
            Some(Rejection::Journal(JournalError::InvalidField))
        );
    }
}
