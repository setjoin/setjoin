//! Per-recipient preflight for authenticated relay of one unchanged message.
//! The caller owns relay authorization, DNS discovery and authentication. Use
//! trusted evidence for this message and hop, refreshed on connection reuse.
//! No I/O, route fallback or retry in plaintext on failure.
#![forbid(unsafe_code)]

use crate::{
    inbound::dmarc_align as dmarc,
    outbound::{connector_policy as send, mta_sts_policy as sts, tls_connector_profile as tls},
    receive_connector as receive,
};
use std::{collections::BTreeMap, net::IpAddr};

// Bound selector scans, name comparisons and certificate parsing per attempt.
const MAX_CONNECTORS: usize = 256;
const MAX_SCOPES_PER_CONNECTOR: usize = 256;
const MAX_NAME_BYTES: usize = 256;
const MAX_DKIM_PASSES: usize = 64;
const MAX_LEAF_BYTES: usize = 65_536;

pub struct TransportPolicy<'a> {
    /// Enabled connectors for this listener binding only.
    pub receive_connectors: &'a [receive::ReceiveConnector],
    pub send_connectors: &'a [send::SendConnector],
    /// Exact send connector names. Even opportunistic routes need a profile.
    pub tls_profiles: &'a BTreeMap<&'a str, tls::TlsConnectorProfile<'a>>,
}

#[derive(Clone, Copy)]
pub struct Inbound<'a> {
    pub remote_ip: IpAddr,
    pub tls_active: bool,
    /// Successful authentication or verified external trust on this session.
    /// Neither a requested mechanism nor STARTTLS alone proves authentication.
    pub verified_auth: Option<receive::AuthMechanism>,
    pub message_bytes: u64,
    pub recipients: u32,
    /// Count before this message on the selected connector.
    pub accepted_last_minute: u32,
    pub record: &'a dmarc::Record,
    pub authentication: dmarc::Request<'a>,
}

#[derive(Clone, Copy)]
pub struct Outbound<'a> {
    pub recipient_domain: &'a str,
    /// Actual DNS target of this session, never an SMTP banner or certificate claim.
    pub host: &'a str,
    pub port: u16,
    pub tls: tls::TlsEvidence<'a>,
    pub now_unix: i64,
    pub dane_verified: bool,
    /// Discovery or PolicyCache::refresh for this exact recipient domain.
    /// Ok(None) means known absence. Propagate lookup failures as Err.
    pub mta_sts: Result<Option<&'a sts::Policy>, sts::Failure>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Approval<'a> {
    pub receive_connector_id: u64,
    pub send_connector: &'a send::SendConnector,
    pub dmarc: dmarc::Evaluation,
    pub transport: send::TransportEvidence,
    pub mta_sts: sts::Decision,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InputLimit,
    NoReceiveConnector,
    NoRecipients,
    AuthenticationRequired,
    Receive(receive::Rejection),
    InvalidDmarc(dmarc::EvaluationError),
    DmarcReject,
    DmarcQuarantine,
    Send(send::PolicyError),
    WrongTarget,
    MissingTlsProfile,
    Tls(tls::Rejection),
    Defer(sts::Failure),
    InsufficientSecurity(send::MinimumSecurity),
}

impl<'a> TransportPolicy<'a> {
    /// Evaluate once per recipient before sending. Only Ok permits transmission.
    /// A monitoring-only DMARC disposition preserves the actual alignment result.
    pub fn evaluate(
        &self,
        inbound: Inbound<'_>,
        outbound: Outbound<'_>,
    ) -> Result<Approval<'a>, Rejection> {
        let receive_connector_id = self.check_receive(inbound)?;
        let dmarc = dmarc::evaluate(inbound.record, inbound.authentication)
            .map_err(Rejection::InvalidDmarc)?;
        match dmarc.disposition {
            dmarc::Policy::Reject => return Err(Rejection::DmarcReject),
            dmarc::Policy::Quarantine => return Err(Rejection::DmarcQuarantine),
            dmarc::Policy::None => {}
        }

        let (sender, profile) = self.route(outbound, inbound.message_bytes)?;
        let mta_sts = check_mta_sts(outbound)?;
        let transport = match profile
            .evaluate(outbound.tls, outbound.now_unix)
            .map_err(Rejection::Tls)?
        {
            tls::Transport::Plaintext => send::TransportEvidence::Plaintext,
            tls::Transport::Tls => send::TransportEvidence::Tls {
                dane_verified: outbound.dane_verified,
                // A compliant testing policy does not prove enforcement.
                mta_sts_enforced: matches!(outbound.mta_sts, Ok(Some(p)) if p.mode() == sts::Mode::Enforce)
                    && mta_sts == sts::Decision::Compliant,
            },
        };
        if !sender.minimum_security.allows(transport) {
            return Err(Rejection::InsufficientSecurity(sender.minimum_security));
        }
        Ok(Approval {
            receive_connector_id,
            send_connector: sender,
            dmarc,
            transport,
            mta_sts,
        })
    }

    fn check_receive(&self, inbound: Inbound<'_>) -> Result<u64, Rejection> {
        if self.receive_connectors.len() > MAX_CONNECTORS
            || self
                .receive_connectors
                .iter()
                .any(|c| c.remote_ip_ranges.len() > MAX_SCOPES_PER_CONNECTOR)
            || inbound.authentication.dkim_passes.len() > MAX_DKIM_PASSES
        {
            return Err(Rejection::InputLimit);
        }
        let receiver = receive::select_connector(self.receive_connectors, inbound.remote_ip)
            .ok_or(Rejection::NoReceiveConnector)?;
        let mechanism = inbound
            .verified_auth
            .ok_or(Rejection::AuthenticationRequired)?;
        receiver
            .auth_mechanisms
            .check(mechanism, inbound.tls_active)
            .map_err(Rejection::Receive)?;
        if inbound.recipients == 0 {
            return Err(Rejection::NoRecipients);
        }
        receiver
            .check_quotas(
                inbound.message_bytes,
                inbound.recipients,
                inbound.accepted_last_minute,
            )
            .map_err(Rejection::Receive)?;

        Ok(receiver.id)
    }

    fn route(
        &self,
        outbound: Outbound<'_>,
        message_bytes: u64,
    ) -> Result<(&'a send::SendConnector, tls::TlsConnectorProfile<'a>), Rejection> {
        if self.send_connectors.len() > MAX_CONNECTORS
            || self.tls_profiles.len() > MAX_CONNECTORS
            || self.send_connectors.iter().any(|c| {
                c.enabled
                    && (c.name.len() > MAX_NAME_BYTES
                        || c.address_spaces.len() > MAX_SCOPES_PER_CONNECTOR)
            })
            || matches!(outbound.tls, tls::TlsEvidence::Negotiated(s) if s.leaf_der.len() > MAX_LEAF_BYTES)
        {
            return Err(Rejection::InputLimit);
        }
        let sender = send::select_connector(
            self.send_connectors,
            outbound.recipient_domain,
            message_bytes,
        )
        .map_err(Rejection::Send)?;
        check_target(&sender.target, outbound.host, outbound.port)?;
        let profile = self
            .tls_profiles
            .get(sender.name.as_str())
            .ok_or(Rejection::MissingTlsProfile)?;
        if matches!(profile.mode, tls::TlsMode::DomainValidation { reference } if reference.len() > 254)
        {
            return Err(Rejection::InputLimit);
        }

        Ok((sender, *profile))
    }
}

fn check_target(target: &send::RoutingTarget, host: &str, port: u16) -> Result<(), Rejection> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if rustls_pki_types::DnsName::try_from(host).is_err()
        || host.contains('_')
        || host.ends_with('.')
    {
        return Err(Rejection::WrongTarget);
    }
    match target {
        send::RoutingTarget::DirectMx if port == 25 => Ok(()),
        send::RoutingTarget::SmartHost {
            host: name,
            port: expected,
        } if host.eq_ignore_ascii_case(name) && port == *expected => Ok(()),
        _ => Err(Rejection::WrongTarget),
    }
}

fn check_mta_sts(hop: Outbound<'_>) -> Result<sts::Decision, Rejection> {
    let Some(policy) = hop.mta_sts.map_err(Rejection::Defer)? else {
        return Ok(sts::Decision::Opportunistic);
    };
    if policy.mode() == sts::Mode::None {
        return Ok(sts::Decision::Opportunistic);
    }
    // STS authenticates the actual MX independently of the connector's
    // configured reference, pin, encryption floor and any DANE result.
    let mx_profile = tls::TlsConnectorProfile {
        mode: tls::TlsMode::DomainValidation {
            reference: hop.host,
        },
        certificate_pin: None,
    };
    let verified = match mx_profile.evaluate(hop.tls, hop.now_unix) {
        Ok(tls::Transport::Tls) => Ok(()),
        Ok(tls::Transport::Plaintext) | Err(tls::Rejection::TlsRequired) => {
            Err(sts::Failure::StartTlsNotSupported)
        }
        Err(tls::Rejection::NameMismatch) => Err(sts::Failure::CertificateHostMismatch),
        Err(tls::Rejection::UntrustedIssuer) => Err(sts::Failure::CertificateNotTrusted),
        Err(tls::Rejection::Expired) => Err(sts::Failure::CertificateExpired),
        Err(_) => Err(sts::Failure::ValidationFailure),
    };
    match policy.evaluate(hop.host, verified) {
        sts::Decision::Defer(reason) => Err(Rejection::Defer(reason)),
        decision => Ok(decision),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use receive::AuthMechanism::{BasicAuth, BasicAuthRequireTls, Integrated};
    use send::MinimumSecurity::{Dane, MtaSts, Opportunistic, RequiredTls};
    use tls::TlsEvidence::{HandshakeFailed, Negotiated, StartTlsUnavailable};
    use tls::TlsMode::{DomainValidation, MandatoryTls};

    const MX: &str = "mx.example.org";
    const ALIAS: &str = "relay.example.net";
    const ENFORCE: &str = "version: STSv1\nmode: enforce\nmx: *.example.org\nmax_age: 60";

    fn profile(mode: tls::TlsMode<'_>) -> tls::TlsConnectorProfile<'_> {
        tls::TlsConnectorProfile {
            mode,
            certificate_pin: None,
        }
    }

    struct Config {
        receive: [receive::ReceiveConnector; 2],
        send: [send::SendConnector; 2],
        profiles: BTreeMap<&'static str, tls::TlsConnectorProfile<'static>>,
        record: dmarc::Record,
    }

    impl Config {
        fn new() -> Self {
            let broad = receive::ReceiveConnector {
                id: 1,
                remote_ip_ranges: vec!["192.0.2.0/24".parse().unwrap()],
                auth_mechanisms: receive::AuthMechanisms::new(&[BasicAuth, Integrated]),
                max_message_bytes: None,
                max_recipients: None,
                messages_per_minute: None,
                tarpit_interval: std::time::Duration::ZERO,
            };
            let narrow = receive::ReceiveConnector {
                id: 2,
                remote_ip_ranges: vec!["192.0.2.7/32".parse().unwrap()],
                auth_mechanisms: receive::AuthMechanisms::new(&[BasicAuth, BasicAuthRequireTls]),
                max_recipients: Some(2),
                messages_per_minute: Some(3),
                ..broad.clone()
            };
            let route = |name: &str| send::SendConnector {
                name: name.into(),
                enabled: true,
                address_spaces: vec![send::AddressSpace {
                    pattern: name.into(),
                    cost: 1,
                }],
                target: send::RoutingTarget::DirectMx,
                minimum_security: Opportunistic,
                max_message_bytes: 1024,
            };
            Self {
                receive: [broad, narrow],
                send: [route("*"), route("example.org")],
                profiles: BTreeMap::from([
                    ("*", profile(tls::TlsMode::Opportunistic)),
                    ("example.org", profile(MandatoryTls)),
                ]),
                record: dmarc::Record::parse("v=DMARC1; p=reject").unwrap(),
            }
        }

        fn inbound(&self) -> Inbound<'_> {
            Inbound {
                remote_ip: "::ffff:192.0.2.7".parse().unwrap(),
                tls_active: true,
                verified_auth: Some(BasicAuth),
                message_bytes: 1024,
                recipients: 2,
                accepted_last_minute: 2,
                record: &self.record,
                authentication: dmarc::Request {
                    from_domain: "news.example.co.uk",
                    policy_domain: "example.co.uk",
                    spf_pass: Some("bounce.example.co.uk"),
                    dkim_passes: &["other.co.uk", "example.co.uk"],
                    sample_seed: 10,
                },
            }
        }

        fn policy(&self) -> TransportPolicy<'_> {
            TransportPolicy {
                receive_connectors: &self.receive,
                send_connectors: &self.send,
                tls_profiles: &self.profiles,
            }
        }

        fn check(&self, hop: Outbound<'_>) -> Result<Approval<'_>, Rejection> {
            self.policy().evaluate(self.inbound(), hop)
        }
    }

    fn hop(tls: tls::TlsEvidence<'_>) -> Outbound<'_> {
        Outbound {
            recipient_domain: "EXAMPLE.org",
            host: MX,
            port: 25,
            tls,
            now_unix: 1_750_000_000,
            dane_verified: false,
            mta_sts: Ok(None),
        }
    }

    fn certificate(name: &str) -> Vec<u8> {
        rcgen::generate_simple_self_signed(vec![name.to_owned()])
            .unwrap()
            .cert
            .der()
            .to_vec()
    }

    fn session(leaf_der: &[u8]) -> tls::TlsSession<'_> {
        tls::TlsSession {
            version: 0x0304,
            leaf_der,
            ca_verified: true,
            revocation: tls::RevocationStatus::Good,
        }
    }

    #[test]
    fn receive_refusals_never_fall_back_to_a_broader_network() {
        let config = Config::new();
        let policy = config.policy();
        let check = |input| {
            policy
                .evaluate(input, hop(StartTlsUnavailable))
                .unwrap_err()
        };
        let mut input = config.inbound();
        input.tls_active = false;
        assert_eq!(
            check(input),
            Rejection::Receive(receive::Rejection::TlsRequired)
        );
        input.verified_auth = Some(Integrated);
        assert_eq!(
            check(input),
            Rejection::Receive(receive::Rejection::MechanismDisabled)
        );
        input.verified_auth = None;
        assert_eq!(check(input), Rejection::AuthenticationRequired);
        input.remote_ip = "198.51.100.7".parse().unwrap();
        assert_eq!(check(input), Rejection::NoReceiveConnector);

        let mut input = config.inbound();
        input.accepted_last_minute = 3;
        assert_eq!(
            check(input),
            Rejection::Receive(receive::Rejection::RateLimited)
        );
        input.recipients = 3;
        assert_eq!(
            check(input),
            Rejection::Receive(receive::Rejection::TooManyRecipients)
        );
        input.recipients = 0;
        assert_eq!(check(input), Rejection::NoRecipients);
    }

    #[test]
    fn independent_alignment_modes_and_sampled_disposition_gate_the_route() {
        let mut config = Config::new();
        let der = certificate(MX);
        let outbound = hop(Negotiated(session(&der)));
        for (modes, spf, dkim) in [
            ("aspf=s; adkim=r", false, true),
            ("aspf=r; adkim=s", true, false),
        ] {
            config.record = dmarc::Record::parse(&format!("v=DMARC1; p=reject; {modes}")).unwrap();
            let approval = config.check(outbound).unwrap();
            assert_eq!(approval.receive_connector_id, 2);
            assert_eq!(approval.send_connector.name, "example.org");
            assert_eq!(
                (approval.dmarc.spf_aligned, approval.dmarc.dkim_aligned),
                (spf, dkim)
            );
        }
        config.record =
            dmarc::Record::parse("v=DMARC1; p=none; sp=reject; aspf=s; adkim=s; pct=50").unwrap();
        assert_eq!(config.check(outbound), Err(Rejection::DmarcReject));
        let mut input = config.inbound();
        input.authentication.sample_seed = 50;
        assert_eq!(
            config.policy().evaluate(input, outbound),
            Err(Rejection::DmarcQuarantine)
        );
        input.authentication.spf_pass = Some("NEWS.example.co.uk.");
        assert!(config
            .policy()
            .evaluate(input, outbound)
            .unwrap()
            .dmarc
            .passed());
        input.authentication.policy_domain = "other.co.uk";
        assert_eq!(
            config.policy().evaluate(input, outbound),
            Err(Rejection::InvalidDmarc(
                dmarc::EvaluationError::InapplicablePolicy
            ))
        );
    }

    #[test]
    fn winning_route_keeps_its_size_tls_and_target_constraints() {
        let mut config = Config::new();
        let plain = hop(StartTlsUnavailable);
        assert_eq!(
            config.check(plain),
            Err(Rejection::Tls(tls::Rejection::TlsRequired))
        );
        config.send[1].max_message_bytes = 1023;
        assert_eq!(
            config.check(plain),
            Err(Rejection::Send(send::PolicyError::MessageTooLarge))
        );
        config.send[1].max_message_bytes = 1024;
        config.profiles.remove("example.org");
        assert_eq!(config.check(plain), Err(Rejection::MissingTlsProfile));
        config
            .profiles
            .insert("example.org", profile(tls::TlsMode::Opportunistic));
        config.send[1].target = send::RoutingTarget::SmartHost {
            host: ALIAS.into(),
            port: 2525,
        };
        assert_eq!(config.check(plain), Err(Rejection::WrongTarget));
        let smart = Outbound {
            host: ALIAS,
            port: 2525,
            ..plain
        };
        assert_eq!(
            config.check(smart).unwrap().transport,
            send::TransportEvidence::Plaintext
        );
        config.send[1].minimum_security = RequiredTls;
        assert_eq!(
            config.check(smart),
            Err(Rejection::InsufficientSecurity(RequiredTls))
        );
    }

    #[test]
    fn enforce_requires_authorized_mx_and_trusted_tls_even_for_opportunistic_dane() {
        let mut config = Config::new();
        config
            .profiles
            .insert("example.org", profile(tls::TlsMode::Opportunistic));
        let policy = sts::Policy::parse(ENFORCE).unwrap();
        let der = certificate(MX);
        let mut outbound = hop(Negotiated(session(&der)));
        outbound.dane_verified = true;
        outbound.mta_sts = Ok(Some(&policy));
        assert_eq!(
            config.check(outbound).unwrap().transport,
            send::TransportEvidence::Tls {
                dane_verified: true,
                mta_sts_enforced: true
            }
        );
        for (tls, failure) in [
            (StartTlsUnavailable, sts::Failure::StartTlsNotSupported),
            (HandshakeFailed, sts::Failure::ValidationFailure),
            (
                Negotiated(tls::TlsSession {
                    ca_verified: false,
                    ..session(&der)
                }),
                sts::Failure::CertificateNotTrusted,
            ),
        ] {
            assert_eq!(
                config.check(Outbound { tls, ..outbound }),
                Err(Rejection::Defer(failure))
            );
        }
        let wrong = certificate(ALIAS);
        outbound.host = ALIAS;
        outbound.tls = Negotiated(session(&wrong));
        assert_eq!(
            config.check(outbound),
            Err(Rejection::Defer(sts::Failure::ValidationFailure))
        );
    }

    #[test]
    fn failed_refresh_never_reopens_plaintext_even_after_cache_expiry() {
        let mut config = Config::new();
        config
            .profiles
            .insert("example.org", profile(tls::TlsMode::Opportunistic));
        let mut cache = sts::PolicyCache::default();
        cache
            .refresh(0, Ok(sts::Policy::parse(ENFORCE).unwrap()))
            .unwrap();
        let mut attempt = |now| {
            config.check(Outbound {
                mta_sts: cache.refresh(now, Err(sts::Failure::StsPolicyFetchError)),
                ..hop(StartTlsUnavailable)
            })
        };
        assert_eq!(
            attempt(59),
            Err(Rejection::Defer(sts::Failure::StartTlsNotSupported))
        );
        assert_eq!(
            attempt(60),
            Err(Rejection::Defer(sts::Failure::StsPolicyFetchError))
        );
    }

    #[test]
    fn enforce_and_connector_validate_both_names_and_keep_the_pin() {
        let mut config = Config::new();
        config.profiles.insert(
            "example.org",
            profile(DomainValidation { reference: ALIAS }),
        );
        let policy = sts::Policy::parse(ENFORCE).unwrap();
        let der = certificate(MX);
        let other = certificate(ALIAS);
        let mut outbound = hop(Negotiated(session(&other)));
        outbound.mta_sts = Ok(Some(&policy));
        assert_eq!(
            config.check(outbound),
            Err(Rejection::Defer(sts::Failure::CertificateHostMismatch))
        );
        outbound.tls = Negotiated(session(&der));
        assert_eq!(
            config.check(outbound),
            Err(Rejection::Tls(tls::Rejection::NameMismatch))
        );
        let mut pinned = profile(DomainValidation { reference: MX });
        config.profiles.insert("example.org", pinned);
        config.send[1].minimum_security = MtaSts;
        assert_eq!(
            config.check(outbound).unwrap().mta_sts,
            sts::Decision::Compliant
        );
        pinned.certificate_pin = Some([0; 32]);
        config.profiles.insert("example.org", pinned);
        assert_eq!(
            config.check(outbound),
            Err(Rejection::Tls(tls::Rejection::PinMismatch))
        );
    }

    #[test]
    fn testing_reports_without_granting_enforcement_or_weakening_other_floors() {
        let mut config = Config::new();
        let policy = sts::Policy::parse(&ENFORCE.replace("enforce", "testing")).unwrap();
        let mut outbound = hop(StartTlsUnavailable);
        outbound.mta_sts = Ok(Some(&policy));
        assert_eq!(
            config.check(outbound),
            Err(Rejection::Tls(tls::Rejection::TlsRequired))
        );
        config
            .profiles
            .insert("example.org", profile(tls::TlsMode::Opportunistic));
        assert_eq!(
            config.check(outbound).unwrap().mta_sts,
            sts::Decision::ReportOnly(sts::Failure::StartTlsNotSupported)
        );
        outbound.tls = HandshakeFailed;
        assert_eq!(
            config.check(outbound),
            Err(Rejection::Tls(tls::Rejection::HandshakeFailed))
        );
        let der = certificate(MX);
        outbound.tls = Negotiated(session(&der));
        config.send[1].minimum_security = MtaSts;
        assert_eq!(
            config.check(outbound),
            Err(Rejection::InsufficientSecurity(MtaSts))
        );
        config.send[1].minimum_security = Dane;
        assert_eq!(
            config.check(outbound),
            Err(Rejection::InsufficientSecurity(Dane))
        );
    }

    #[test]
    fn excessive_evidence_fails_before_certificate_or_alignment_checks() {
        let config = Config::new();
        let der = vec![0; MAX_LEAF_BYTES + 1];
        assert_eq!(
            config.check(hop(Negotiated(session(&der)))),
            Err(Rejection::InputLimit)
        );
        let mut input = config.inbound();
        input.authentication.dkim_passes = &["example.co.uk"; MAX_DKIM_PASSES + 1];
        assert_eq!(
            config.policy().evaluate(input, hop(StartTlsUnavailable)),
            Err(Rejection::InputLimit)
        );
    }
}
