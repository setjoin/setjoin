//! Outbound authorization for one policy domain, active policy and UTC day.
//! Check the MX before connecting, record each attempted session once, then
//! plan each recipient on that session. Refresh the guard when policy changes.
//! Discovery, authentication, SMTP and report submission stay with the caller.
#![forbid(unsafe_code)]

use super::{
    arc_chain_validator::{evaluate_arc_chain, ArcCv},
    connector_policy::{RemoteDomainPolicy, RoutingTarget, SendConnector, TransportEvidence},
    exchange_pipeline::{self, Journaling, OutboundMessage, OutboundPlan, Rejection},
    mta_sts_policy::{Decision, Failure, Mode, Policy, ReportError, TlsReport},
};
use jiff::civil::Date;
use rustls_pki_types::DnsName;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardError {
    InvalidMx,
    WrongDestination,
    Defer(Failure),
    Report(ReportError),
    ArcRejected,
    Pipeline(Rejection),
}

/// Trusted observations for this connection. Only a successful STARTTLS
/// handshake with a trusted, current, name-matching certificate is VerifiedTls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    VerifiedTls {
        dane_verified: bool,
    },
    /// An actual plaintext connection to a peer without STARTTLS.
    Plaintext,
    /// No usable connection. A fallback would be a separate attempt.
    Failed(Failure),
}

pub struct Session<'a> {
    pub mx: &'a str,
    pub port: u16,
    pub sending_ip: IpAddr,
    pub receiving_ip: IpAddr,
    pub transport: Transport,
}

pub struct ExchangeOutboundGuard<'a> {
    domain: &'a str,
    policy: Option<&'a Policy>,
    report: TlsReport,
}

/// Only a usable session can be submitted to the Exchange pipeline.
pub struct GuardedSession<'a> {
    domain: &'a str,
    mx: &'a str,
    port: u16,
    evidence: TransportEvidence,
}

fn validate_mx(mx: &str) -> Result<(), GuardError> {
    if mx.contains('_') || DnsName::try_from(mx).is_err() {
        return Err(GuardError::InvalidMx);
    }
    Ok(())
}

impl<'a> ExchangeOutboundGuard<'a> {
    /// Pass the resolved policy (including any cache refresh error) directly.
    /// Ok(None) means discovery established that no policy applies.
    pub fn new(
        domain: &'a str,
        resolved: Result<Option<&'a Policy>, Failure>,
        day: Date,
    ) -> Result<Self, GuardError> {
        let policy = resolved.map_err(GuardError::Defer)?;
        let report = TlsReport::new(domain, policy, day).map_err(GuardError::Report)?;
        Ok(Self {
            domain: domain.strip_suffix('.').unwrap_or(domain),
            policy,
            report,
        })
    }

    pub fn report(&self) -> &TlsReport {
        &self.report
    }

    /// A skipped MX has no TLS-RPT session. Recheck even on pool reuse.
    pub fn check_mx(&self, mx: &str) -> Result<(), GuardError> {
        validate_mx(mx)?;
        if self
            .policy
            .is_some_and(|p| p.mode() == Mode::Enforce && !p.matches_mx(mx))
        {
            return Err(GuardError::Defer(Failure::ValidationFailure));
        }
        Ok(())
    }

    /// Re-evaluate the actual peer independently of pre-connect checks.
    /// A testing violation is reportable but cannot satisfy an STS connector.
    pub fn record_session<'s>(
        &'s mut self,
        session: Session<'s>,
    ) -> Result<GuardedSession<'s>, GuardError> {
        validate_mx(session.mx)?;
        if session.port == 0 {
            return Err(GuardError::InvalidMx);
        }
        let tls = match session.transport {
            Transport::VerifiedTls { .. } => Ok(()),
            Transport::Plaintext => Err(Failure::StartTlsNotSupported),
            Transport::Failed(reason) => Err(reason),
        };
        let decision = self
            .policy
            .map_or(Decision::Opportunistic, |p| p.evaluate(session.mx, tls));
        let failure = match (decision, session.transport) {
            (Decision::Defer(reason) | Decision::ReportOnly(reason), _)
            | (_, Transport::Failed(reason)) => Some(reason),
            _ => None,
        };
        if let Some(reason) = failure {
            // A full detail table still counts the failure in the summary.
            self.report
                .record_failure(reason, session.mx, session.sending_ip, session.receiving_ip)
                .map_err(GuardError::Report)?;
        } else {
            self.report.record_success().map_err(GuardError::Report)?;
        }

        if let Decision::Defer(reason) = decision {
            return Err(GuardError::Defer(reason));
        }
        let evidence = match session.transport {
            Transport::Failed(reason) => return Err(GuardError::Defer(reason)),
            Transport::Plaintext => TransportEvidence::Plaintext,
            Transport::VerifiedTls { dane_verified } => TransportEvidence::Tls {
                dane_verified,
                mta_sts_enforced: decision == Decision::Compliant
                    && self.policy.is_some_and(|p| p.mode() == Mode::Enforce),
            },
        };
        Ok(GuardedSession {
            domain: self.domain,
            mx: session.mx.strip_suffix('.').unwrap_or(session.mx),
            port: session.port,
            evidence,
        })
    }
}

impl GuardedSession<'_> {
    /// Supply mail-auth's signature and body verification verdict for these
    /// exact bytes. Use None only for an absent chain and Fail for any error.
    /// Journal reports remain confidential and separate from SMTP DATA.
    pub fn plan_outbound<'a>(
        &self,
        connectors: &'a [SendConnector],
        remote_domains: &'a [RemoteDomainPolicy],
        message: &OutboundMessage<'_>,
        signature_verdict: ArcCv,
        trusted_sealers: &[&str],
        journaling: Journaling<'_>,
    ) -> Result<OutboundPlan<'a>, GuardError> {
        let (_, domain) = message
            .recipient
            .rsplit_once('@')
            .ok_or(GuardError::Pipeline(Rejection::InvalidRecipient))?;
        if !domain.eq_ignore_ascii_case(self.domain) {
            return Err(GuardError::WrongDestination);
        }
        let chain = arc_verdict(message.bytes, trusted_sealers);
        if chain == ArcCv::Fail || chain != signature_verdict {
            return Err(GuardError::ArcRejected);
        }
        let plan = exchange_pipeline::plan_outbound(
            connectors,
            remote_domains,
            message,
            self.evidence,
            journaling,
        )
        .map_err(GuardError::Pipeline)?;
        if let RoutingTarget::SmartHost { host, port } = &plan.connector.target {
            if !host.eq_ignore_ascii_case(self.mx) || *port != self.port {
                return Err(GuardError::WrongDestination);
            }
        }
        Ok(plan)
    }
}

const MAX_HEADER_BYTES: usize = 1024 * 1024;

// Read repeated fields from the final message so an omitted or substituted
// header list cannot hide a broken chain. Never decode the binary body.
fn arc_verdict(raw: &[u8], trusted_sealers: &[&str]) -> ArcCv {
    let end = raw
        .split_inclusive(|b| *b == b'\n')
        .take_while(|line| *line != b"\n" && *line != b"\r\n")
        .try_fold(0usize, |len, line| {
            let next = len
                .checked_add(line.len())
                .filter(|&n| n <= MAX_HEADER_BYTES)?;
            // MIME unfolding trims ASCII whitespace on continuations, which
            // could otherwise hide a bare CR or form feed from the validator.
            let content = line.strip_suffix(b"\r\n").unwrap_or(line);
            (!content.contains(&b'\r') && !content.contains(&b'\x0c')).then_some(next)
        });
    let Some(headers) = end.and_then(|n| raw.get(..n)) else {
        return ArcCv::Fail;
    };
    let unfolded = setjoin_mime::unfold_headers(headers);
    let Ok(text) = std::str::from_utf8(&unfolded) else {
        return ArcCv::Fail;
    };
    let mut fields = Vec::new();
    for line in text.split_terminator('\n') {
        let Some((name, value)) = line.split_once(':') else {
            return ArcCv::Fail;
        };
        fields.push((name, value));
    }
    evaluate_arc_chain(&fields, trusted_sealers)
}

#[cfg(test)]
mod tests {
    use super::super::{
        connector_policy::{AddressSpace, AllowedOofType, MinimumSecurity},
        exchange_pipeline::MessageKind,
        mta_sts_policy::PolicyCache,
    };
    use super::*;
    use setjoin_mime::journal_envelope::{parse_journal_envelope, JournalEnvelope, Recipient};

    const MX: &str = "MX.example.test.";
    const TLS: Transport = Transport::VerifiedTls {
        dane_verified: false,
    };
    const SIGNED: &[u8] = b"From: sender@example.test\r\n\
        ARC-Seal: i=1; cv=none; d=mx.relay.test;\r\n\ta=rsa-sha256; s=k; b=YQ==\r\n\
        ARC-Message-Signature: i=1; a=rsa-sha256; d=relay.test; s=k; h=from; bh=Yg==; b=YQ==\r\n\
        ARC-Authentication-Results: i=1; relay.test; none\r\n\r\n\xff";
    const UNSIGNED: &[u8] = b"Subject:\ttest\r\n\r\nARC-Seal: body only\r\n\xff";

    fn day() -> Date {
        Date::new(2026, 12, 26).unwrap()
    }

    fn policy(mode: &str) -> Policy {
        Policy::parse(&format!(
            "version: STSv1\nmode: {mode}\nmx: *.example.test\nmax_age: 60"
        ))
        .unwrap()
    }

    fn guard(policy: Option<&Policy>) -> ExchangeOutboundGuard<'_> {
        ExchangeOutboundGuard::new("Example.Test.", Ok(policy), day()).unwrap()
    }

    fn attempt(transport: Transport) -> Session<'static> {
        Session {
            mx: MX,
            port: 25,
            sending_ip: [192, 0, 2, 1].into(),
            receiving_ip: [192, 0, 2, 2].into(),
            transport,
        }
    }

    fn connector(minimum_security: MinimumSecurity) -> SendConnector {
        SendConnector {
            name: "outbound".into(),
            enabled: true,
            address_spaces: vec![AddressSpace {
                pattern: "*".into(),
                cost: 1,
            }],
            target: RoutingTarget::DirectMx,
            minimum_security,
            max_message_bytes: 1024,
        }
    }

    fn remote() -> RemoteDomainPolicy {
        RemoteDomainPolicy {
            domain: "*".into(),
            allowed_oof_type: AllowedOofType::None,
            auto_forward_enabled: false,
            auto_reply_enabled: false,
            tnef_enabled: false,
            delivery_report_enabled: false,
            ndr_enabled: false,
        }
    }

    fn message(bytes: &[u8]) -> OutboundMessage<'_> {
        OutboundMessage {
            recipient: "Lee@example.test",
            bytes,
            kind: MessageKind::Ordinary,
            auto_forwarded: false,
            has_tnef: false,
        }
    }

    fn plan(session: &GuardedSession<'_>, floor: MinimumSecurity) -> Result<(), GuardError> {
        session
            .plan_outbound(
                &[connector(floor)],
                &[remote()],
                &message(UNSIGNED),
                ArcCv::None,
                &[],
                Journaling::NotRequired,
            )
            .map(|_| ())
    }

    fn report(
        guard: &ExchangeOutboundGuard<'_>,
        successes: u64,
        failures: u64,
    ) -> serde_json::Value {
        let json = guard.report().to_json("Sender", "rpt@example.test", "r1");
        assert_eq!(
            json.pointer("/policies/0/summary").unwrap(),
            &serde_json::json!({
                "total-successful-session-count": successes,
                "total-failure-session-count": failures,
            })
        );
        json.pointer("/policies/0").unwrap().clone()
    }

    #[test]
    fn ordinary_headers_allow_tabs_but_reject_other_controls() {
        assert_eq!(arc_verdict(UNSIGNED, &[]), ArcCv::None);
        assert_eq!(
            arc_verdict(b"Subject: a\r\n\tb\x0c\r\n\r\n", &[]),
            ArcCv::Fail
        );
        assert_eq!(
            arc_verdict(b"Subject: a\r\n\t\rb\r\n\r\n", &[]),
            ArcCv::Fail
        );
        for c in ['\x01', '\x0b', '\x7f', '\u{85}'] {
            let header = format!("Subject: one\r\n\ttwo{c}three\r\n");
            let raw = [header.as_bytes(), SIGNED].concat();
            assert_eq!(arc_verdict(&raw, &["relay.test"]), ArcCv::Fail);
        }
    }

    #[test]
    fn header_budget_excludes_the_binary_body() {
        let mut raw = b"Subject: ".to_vec();
        raw.resize(MAX_HEADER_BYTES - 2, b'a');
        raw.extend_from_slice(b"\r\n\r\n\xff");
        assert_eq!(arc_verdict(&raw, &[]), ArcCv::None);
        raw.insert(9, b'a');
        assert_eq!(arc_verdict(&raw, &[]), ArcCv::Fail);
    }

    #[test]
    fn enforced_session_with_trusted_arc_preserves_the_journal_and_counts_once() {
        let policy = policy("enforce");
        let mut guard = guard(Some(&policy));
        guard.check_mx(MX).unwrap();
        let session = guard.record_session(attempt(TLS)).unwrap();
        let connectors = [connector(MinimumSecurity::MtaSts)];
        let domains = [remote()];
        let msg = message(SIGNED);
        let envelope = JournalEnvelope {
            sender: "sender@example.test",
            message_id: "<id@example.test>",
            recipients: vec![Recipient::Bcc(msg.recipient)],
            expanded: vec![],
            on_behalf_of: None,
            timestamp_unix: 1234567890,
        };
        let approved = session
            .plan_outbound(
                &connectors,
                &domains,
                &msg,
                ArcCv::Pass,
                &["relay.test"],
                Journaling::Required(&envelope),
            )
            .unwrap();
        let bytes = approved.journal_report.unwrap();
        let (metadata, original) = parse_journal_envelope(&bytes).unwrap();
        assert_eq!(metadata, envelope);
        assert_eq!(original, SIGNED);
        assert_eq!(plan(&session, MinimumSecurity::MtaSts), Ok(()));
        let json = report(&guard, 1, 0);
        assert_eq!(
            json.pointer("/policy/policy-domain").unwrap(),
            "example.test"
        );
        assert_eq!(json.pointer("/policy/policy-type").unwrap(), "sts");
    }

    #[test]
    fn enforce_is_rechecked_on_reuse_and_failed_refresh_never_authorizes_plaintext() {
        let mut cache = PolicyCache::default();
        cache.refresh(10, Ok(policy("enforce"))).unwrap();
        let refresh_error = Failure::StsPolicyFetchError;
        let mut guard = ExchangeOutboundGuard::new(
            "example.test",
            cache.refresh(69, Err(refresh_error)),
            day(),
        )
        .unwrap();
        let wrong_mx = "nested.mx.example.test";
        let mismatch = GuardError::Defer(Failure::ValidationFailure);
        assert_eq!(guard.check_mx(wrong_mx), Err(mismatch));
        assert_eq!(
            guard
                .record_session(Session {
                    mx: wrong_mx,
                    ..attempt(Transport::VerifiedTls {
                        dane_verified: true
                    })
                })
                .err(),
            Some(mismatch)
        );
        for (transport, reason) in [
            (Transport::Plaintext, Failure::StartTlsNotSupported),
            (
                Transport::Failed(Failure::CertificateExpired),
                Failure::CertificateExpired,
            ),
        ] {
            assert_eq!(
                guard.record_session(attempt(transport)).err(),
                Some(GuardError::Defer(reason))
            );
        }
        let json = report(&guard, 0, 3);
        assert_eq!(
            json.pointer("/failure-details")
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            ExchangeOutboundGuard::new(
                "example.test",
                cache.refresh(70, Err(refresh_error)),
                day()
            )
            .err(),
            Some(GuardError::Defer(refresh_error))
        );
    }

    #[test]
    fn testing_reports_violations_without_fabricating_tls_or_enforcement() {
        let testing = policy("testing");
        let mut guard = guard(Some(&testing));
        let plain = guard.record_session(attempt(Transport::Plaintext)).unwrap();
        assert_eq!(plan(&plain, MinimumSecurity::Opportunistic), Ok(()));
        assert_eq!(
            plan(&plain, MinimumSecurity::RequiredTls),
            Err(GuardError::Pipeline(Rejection::InsufficientSecurity(
                MinimumSecurity::RequiredTls
            )))
        );
        let tls = guard.record_session(attempt(TLS)).unwrap();
        assert_eq!(plan(&tls, MinimumSecurity::RequiredTls), Ok(()));
        assert_eq!(
            plan(&tls, MinimumSecurity::MtaSts),
            Err(GuardError::Pipeline(Rejection::InsufficientSecurity(
                MinimumSecurity::MtaSts
            )))
        );
        let json = report(&guard, 1, 1);
        assert_eq!(
            json.pointer("/failure-details/0/result-type").unwrap(),
            "starttls-not-supported"
        );
        assert_eq!(
            json.pointer("/failure-details/0/receiving-mx-hostname")
                .unwrap(),
            "mx.example.test"
        );
    }

    #[test]
    fn independent_dane_proof_and_hard_failures_survive_opportunistic_policy() {
        let mut guard = guard(None);
        let failure = Failure::DaneRequired;
        assert_eq!(
            guard
                .record_session(attempt(Transport::Failed(failure)))
                .err(),
            Some(GuardError::Defer(failure))
        );
        let tls = guard.record_session(attempt(TLS)).unwrap();
        assert_eq!(
            plan(&tls, MinimumSecurity::Dane),
            Err(GuardError::Pipeline(Rejection::InsufficientSecurity(
                MinimumSecurity::Dane
            )))
        );
        let dane = guard
            .record_session(attempt(Transport::VerifiedTls {
                dane_verified: true,
            }))
            .unwrap();
        assert_eq!(plan(&dane, MinimumSecurity::Dane), Ok(()));
        assert_eq!(
            plan(&dane, MinimumSecurity::MtaSts),
            Err(GuardError::Pipeline(Rejection::InsufficientSecurity(
                MinimumSecurity::MtaSts
            )))
        );
        let json = report(&guard, 2, 1);
        assert_eq!(
            json.pointer("/policy/policy-type").unwrap(),
            "no-policy-found"
        );
    }

    #[test]
    fn explicit_none_allows_plaintext_only_when_the_connector_does() {
        let none = policy("none");
        let mut guard = guard(Some(&none));
        let plain = guard.record_session(attempt(Transport::Plaintext)).unwrap();
        assert_eq!(plan(&plain, MinimumSecurity::Opportunistic), Ok(()));
        assert_eq!(
            plan(&plain, MinimumSecurity::MtaSts),
            Err(GuardError::Pipeline(Rejection::InsufficientSecurity(
                MinimumSecurity::MtaSts
            )))
        );
        report(&guard, 1, 0);
        assert_eq!(
            ExchangeOutboundGuard::new("bad domain", Ok(None), day()).err(),
            Some(GuardError::Report(ReportError::InvalidDomain))
        );
    }

    #[test]
    fn arc_must_agree_with_signature_verification_and_local_trust() {
        let mut guard = guard(None);
        let session = guard.record_session(attempt(TLS)).unwrap();
        let trusted: &[&str] = &["relay.test"];
        let duplicate = [
            b"ARC-Seal: i=1; cv=none; d=relay.test; a=rsa-sha256; s=k; b=YQ==\r\n".as_slice(),
            SIGNED,
        ]
        .concat();
        let failed_chain = [
            b"ARC-Seal: i=2; cv=fail; d=relay.test; a=rsa-sha256; s=k; b=YQ==\r\n\
              ARC-Message-Signature: i=2; a=rsa-sha256; d=relay.test; s=k; h=from; bh=Yg==; b=YQ==\r\n\
              ARC-Authentication-Results: i=2; relay.test; none\r\n".as_slice(),
            SIGNED,
        ].concat();
        for (bytes, verdict, sealers) in [
            (SIGNED, ArcCv::Fail, trusted),
            (SIGNED, ArcCv::None, trusted),
            (SIGNED, ArcCv::Pass, &["other.test"]),
            (duplicate.as_slice(), ArcCv::Pass, trusted),
            (failed_chain.as_slice(), ArcCv::Pass, trusted),
            (UNSIGNED, ArcCv::Pass, trusted),
            (UNSIGNED, ArcCv::Fail, trusted),
        ] {
            assert_eq!(
                session
                    .plan_outbound(
                        &[connector(MinimumSecurity::Opportunistic)],
                        &[remote()],
                        &message(bytes),
                        verdict,
                        sealers,
                        Journaling::NotRequired
                    )
                    .err(),
                Some(GuardError::ArcRejected)
            );
        }
        assert_eq!(plan(&session, MinimumSecurity::RequiredTls), Ok(()));
        report(&guard, 1, 0);
    }

    #[test]
    fn evidence_stays_bound_to_destination_and_pipeline_denials_are_preserved() {
        let mut guard = guard(None);
        assert_eq!(guard.check_mx("bad mx"), Err(GuardError::InvalidMx));
        let session = guard.record_session(attempt(TLS)).unwrap();
        let mut route = connector(MinimumSecurity::RequiredTls);
        let reject = |route: &SendConnector, msg: &OutboundMessage<'_>, journal| {
            session
                .plan_outbound(
                    std::slice::from_ref(route),
                    &[remote()],
                    msg,
                    ArcCv::None,
                    &[],
                    journal,
                )
                .err()
        };
        let mut msg = message(UNSIGNED);
        msg.recipient = "Lee@other.test";
        assert_eq!(
            reject(&route, &msg, Journaling::NotRequired),
            Some(GuardError::WrongDestination)
        );
        msg.recipient = "Lee@example.test";
        msg.kind = MessageKind::NonDeliveryReport;
        assert_eq!(
            reject(&route, &msg, Journaling::NotRequired),
            Some(GuardError::Pipeline(Rejection::MessageKindDenied(msg.kind)))
        );
        msg.kind = MessageKind::Ordinary;
        let envelope = JournalEnvelope {
            sender: "sender@example.test",
            message_id: "<id@example.test>",
            recipients: vec![Recipient::To("other@example.test")],
            expanded: vec![],
            on_behalf_of: None,
            timestamp_unix: 1234567890,
        };
        assert_eq!(
            reject(&route, &msg, Journaling::Required(&envelope)),
            Some(GuardError::Pipeline(Rejection::RecipientMissingFromJournal))
        );
        route.target = RoutingTarget::SmartHost {
            host: "mx.example.test".into(),
            port: 587,
        };
        assert_eq!(
            reject(&route, &msg, Journaling::NotRequired),
            Some(GuardError::WrongDestination)
        );
    }
}
