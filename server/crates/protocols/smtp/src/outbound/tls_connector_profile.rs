//! Exchange Send Connector checks before sending or reusing a session.
//! The TLS stack owns the handshake, chain verification and revocation checks.
//! DANE, MTA-STS and the selected connector's other requirements still apply.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::net::IpAddr;
use subtle::ConstantTimeEq;
use x509_parser::{extensions::GeneralName, parse_x509_certificate};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsMode<'a> {
    /// Permit plaintext only if STARTTLS was absent and no pin is configured.
    Opportunistic,
    /// Require encryption without requiring a trusted issuer.
    MandatoryTls,
    /// Additionally require a verified path to a trusted CA.
    RequireCaSigned,
    /// Require a trusted CA and a matching SAN. Supply the configured peer's
    /// ASCII DNS name (IDNs in A-label form) or bare IP, never a peer claim.
    DomainValidation { reference: &'a str },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsConnectorProfile<'a> {
    pub mode: TlsMode<'a>,
    /// SHA-256 of the complete DER leaf. A pin adds a requirement in every mode.
    pub certificate_pin: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationStatus {
    Good,
    Revoked,
    Unknown,
}

/// Evidence from the same connection and leaf, refreshed on reuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsEvidence<'a> {
    StartTlsUnavailable,
    HandshakeFailed,
    Negotiated(TlsSession<'a>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsSession<'a> {
    /// Negotiated IANA protocol version, never the record's legacy version.
    pub version: u16,
    pub leaf_der: &'a [u8],
    /// True only for a verified server-auth chain to a configured CA.
    pub ca_verified: bool,
    pub revocation: RevocationStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Plaintext,
    Tls,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    TlsRequired,
    HandshakeFailed,
    UnsupportedVersion,
    InvalidCertificate,
    NotYetValid,
    Expired,
    Revoked,
    RevocationUnknown,
    UntrustedIssuer,
    NameMismatch,
    PinMismatch,
}

impl TlsConnectorProfile<'_> {
    /// Evaluate at the supplied Unix time in seconds. A rejection never
    /// authorizes retrying in plaintext, even for an opportunistic connector.
    pub fn evaluate(
        &self,
        evidence: TlsEvidence<'_>,
        now_unix: i64,
    ) -> Result<Transport, Rejection> {
        let session = match evidence {
            TlsEvidence::StartTlsUnavailable => {
                return if self.mode == TlsMode::Opportunistic && self.certificate_pin.is_none() {
                    Ok(Transport::Plaintext)
                } else {
                    Err(Rejection::TlsRequired)
                };
            }
            TlsEvidence::HandshakeFailed => return Err(Rejection::HandshakeFailed),
            TlsEvidence::Negotiated(session) => session,
        };
        // Admit only TLS 1.2 and 1.3. Unknown and reserved codes fail closed.
        if !matches!(session.version, 0x0303 | 0x0304) {
            return Err(Rejection::UnsupportedVersion);
        }
        let Ok(([], leaf)) = parse_x509_certificate(session.leaf_der) else {
            return Err(Rejection::InvalidCertificate);
        };
        if now_unix < leaf.validity().not_before.timestamp() {
            return Err(Rejection::NotYetValid);
        }
        if now_unix > leaf.validity().not_after.timestamp() {
            return Err(Rejection::Expired);
        }
        match session.revocation {
            RevocationStatus::Good => {}
            RevocationStatus::Revoked => return Err(Rejection::Revoked),
            RevocationStatus::Unknown => return Err(Rejection::RevocationUnknown),
        }
        let require_ca = match self.mode {
            TlsMode::Opportunistic | TlsMode::MandatoryTls => false,
            TlsMode::RequireCaSigned | TlsMode::DomainValidation { .. } => true,
        };
        if require_ca && !session.ca_verified {
            return Err(Rejection::UntrustedIssuer);
        }
        if let TlsMode::DomainValidation { reference } = self.mode {
            let san = leaf
                .subject_alternative_name()
                .map_err(|_| Rejection::InvalidCertificate)?
                .ok_or(Rejection::NameMismatch)?;
            if !matches_san(reference, &san.value.general_names) {
                return Err(Rejection::NameMismatch);
            }
        }
        if let Some(pin) = self.certificate_pin {
            let fingerprint: [u8; 32] = Sha256::digest(session.leaf_der).into();
            if !bool::from(fingerprint.ct_eq(&pin)) {
                return Err(Rejection::PinMismatch);
            }
        }
        Ok(Transport::Tls)
    }
}

// RFC 9525: IP-IDs match only iPAddress octets, including the address family.
// DNS-IDs match whole labels. The subject common name is never a candidate.
fn matches_san(reference: &str, names: &[GeneralName<'_>]) -> bool {
    if let Ok(ip) = reference.parse::<IpAddr>() {
        return names.iter().any(|name| match (ip, name) {
            (IpAddr::V4(addr), GeneralName::IPAddress(bytes)) => *bytes == addr.octets(),
            (IpAddr::V6(addr), GeneralName::IPAddress(bytes)) => *bytes == addr.octets(),
            _ => false,
        });
    }

    let host = reference.strip_suffix('.').unwrap_or(reference);
    if !valid_hostname(host) {
        return false;
    }
    // Comparing against the validated host or its exact tail also validates
    // the SAN. Only a complete leftmost label may be replaced by '*'.
    names.iter().any(|name| {
        let GeneralName::DNSName(pattern) = name else {
            return false;
        };
        match pattern.strip_prefix("*.") {
            None => host.eq_ignore_ascii_case(pattern),
            Some(suffix) => host.split_once('.').is_some_and(|(_, tail)| {
                tail.eq_ignore_ascii_case(suffix)
                    && psl::domain_str(&tail.to_ascii_lowercase()).is_some()
            }),
        }
    })
}

fn valid_hostname(host: &str) -> bool {
    // Exclude ambiguous numeric addresses, including dotted IPv4 with leading zeros.
    let last = host.rsplit_once('.').map_or(host, |(_, label)| label);
    host.len() <= 253
        && !last.bytes().all(|b| b.is_ascii_digit())
        && host.split('.').all(|label| {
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
    use rcgen::{date_time_ymd, CertificateParams, DnType, KeyPair};
    use TlsEvidence::{HandshakeFailed, Negotiated, StartTlsUnavailable};
    use TlsMode::{DomainValidation, MandatoryTls, Opportunistic, RequireCaSigned};

    const HOST: &str = "mx.example.test";
    const DOMAIN: TlsMode<'static> = DomainValidation { reference: HOST };
    const MODES: [TlsMode<'static>; 4] = [Opportunistic, MandatoryTls, RequireCaSigned, DOMAIN];
    const NOW: i64 = 1_750_000_000;

    fn profile(mode: TlsMode<'_>) -> TlsConnectorProfile<'_> {
        TlsConnectorProfile {
            mode,
            certificate_pin: None,
        }
    }

    fn certificate(names: &[&str]) -> Vec<u8> {
        let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        let mut params = CertificateParams::new(names).unwrap();
        params.distinguished_name.push(DnType::CommonName, HOST);
        params.not_before = date_time_ymd(2025, 1, 1);
        params.not_after = date_time_ymd(2026, 1, 1);
        let key = KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    // Model the TLS verifier's independent verdicts with synthetic leaf fixtures.
    fn session(leaf_der: &[u8]) -> TlsSession<'_> {
        TlsSession {
            version: 0x0304,
            leaf_der,
            ca_verified: true,
            revocation: RevocationStatus::Good,
        }
    }

    #[test]
    fn only_unpinned_opportunistic_allows_absent_starttls() {
        for mode in MODES {
            let mut policy = profile(mode);
            let expected = if mode == Opportunistic {
                Ok(Transport::Plaintext)
            } else {
                Err(Rejection::TlsRequired)
            };
            assert_eq!(policy.evaluate(StartTlsUnavailable, NOW), expected);
            assert_eq!(
                policy.evaluate(HandshakeFailed, NOW),
                Err(Rejection::HandshakeFailed)
            );
            policy.certificate_pin = Some([1; 32]);
            assert_eq!(
                policy.evaluate(StartTlsUnavailable, NOW),
                Err(Rejection::TlsRequired)
            );
        }
    }

    #[test]
    fn version_floor_and_unknown_versions_apply_in_every_mode() {
        let der = certificate(&[HOST]);
        for mode in MODES {
            let check = |version| {
                profile(mode).evaluate(
                    Negotiated(TlsSession {
                        version,
                        ..session(&der)
                    }),
                    NOW,
                )
            };
            for version in [0, 0x0300, 0x0301, 0x0302, 0x0305, 0xffff] {
                assert_eq!(check(version), Err(Rejection::UnsupportedVersion));
            }
            for version in [0x0303, 0x0304] {
                assert_eq!(check(version), Ok(Transport::Tls));
            }
        }
    }

    #[test]
    fn malformed_missing_and_trailing_der_are_rejected() {
        let mut trailing = certificate(&[HOST]);
        trailing.push(0);
        for der in [&[][..], &[0x30, 0x01], trailing.as_slice()] {
            assert_eq!(
                profile(Opportunistic).evaluate(Negotiated(session(der)), NOW),
                Err(Rejection::InvalidCertificate)
            );
        }
    }

    #[test]
    fn matching_pin_cannot_override_dates_or_revocation() {
        let der = certificate(&[HOST]);
        for mode in MODES {
            let mut policy = profile(mode);
            policy.certificate_pin = Some(Sha256::digest(&der).into());
            let evidence = Negotiated(session(&der));
            assert_eq!(
                policy.evaluate(evidence, 1_735_689_599),
                Err(Rejection::NotYetValid)
            );
            assert_eq!(policy.evaluate(evidence, 1_735_689_600), Ok(Transport::Tls));
            assert_eq!(policy.evaluate(evidence, 1_767_225_600), Ok(Transport::Tls));
            assert_eq!(
                policy.evaluate(evidence, 1_767_225_601),
                Err(Rejection::Expired)
            );
            for (revocation, error) in [
                (RevocationStatus::Revoked, Rejection::Revoked),
                (RevocationStatus::Unknown, Rejection::RevocationUnknown),
            ] {
                let peer = TlsSession {
                    revocation,
                    ..session(&der)
                };
                assert_eq!(policy.evaluate(Negotiated(peer), NOW), Err(error));
            }
        }
    }

    #[test]
    fn pin_binds_the_leaf_and_never_substitutes_for_ca_trust() {
        let der = certificate(&[HOST]);
        let replacement = certificate(&[HOST]);
        for mode in MODES {
            let mut policy = profile(mode);
            policy.certificate_pin = Some(Sha256::digest(&der).into());
            assert_eq!(
                policy.evaluate(Negotiated(session(&der)), NOW),
                Ok(Transport::Tls)
            );
            assert_eq!(
                policy.evaluate(Negotiated(session(&replacement)), NOW),
                Err(Rejection::PinMismatch)
            );
            let peer = TlsSession {
                ca_verified: false,
                ..session(&der)
            };
            let expected = match mode {
                Opportunistic | MandatoryTls => Ok(Transport::Tls),
                RequireCaSigned | DomainValidation { .. } => Err(Rejection::UntrustedIssuer),
            };
            assert_eq!(policy.evaluate(Negotiated(peer), NOW), expected);
        }
    }

    #[test]
    fn domain_validation_never_uses_matching_common_name() {
        for der in [certificate(&[]), certificate(&["other.example.test"])] {
            let evidence = Negotiated(session(&der));
            assert_eq!(
                profile(RequireCaSigned).evaluate(evidence, NOW),
                Ok(Transport::Tls)
            );
            let mut policy = profile(DOMAIN);
            policy.certificate_pin = Some(Sha256::digest(&der).into());
            assert_eq!(policy.evaluate(evidence, NOW), Err(Rejection::NameMismatch));
        }
    }

    #[test]
    fn dns_ids_match_exactly_or_one_whole_leftmost_label() {
        let der = certificate(&["other.test", "MX.Example.Test", "*.Mail.Example.test"]);
        let check = |reference| {
            profile(DomainValidation { reference }).evaluate(Negotiated(session(&der)), NOW)
        };
        for host in [HOST, "MX.EXAMPLE.TEST.", "a.mail.example.test"] {
            assert_eq!(check(host), Ok(Transport::Tls));
        }
        for host in [
            "sub.mx.example.test",
            "mx.example.test.invalid",
            "mail.example.test",
            "two.labels.mail.example.test",
            ".mail.example.test",
            "*.mail.example.test",
            "-mx.mail.example.test",
            "mx_.mail.example.test",
            "mx\0.mail.example.test",
            "é.mail.example.test",
            &format!("{}.mail.example.test", "a".repeat(64)),
        ] {
            assert_eq!(check(host), Err(Rejection::NameMismatch), "{host:?}");
        }
    }

    #[test]
    fn invalid_wildcards_and_public_suffixes_do_not_match() {
        for (host, pattern) in [
            (HOST, "*"),
            (HOST, "m*.example.test"),
            (HOST, "*x.example.test"),
            (HOST, "mx.*.test"),
            (HOST, "*.*.test"),
            (HOST, "mx.example.test\0.invalid"),
            ("example.com", "*.com"),
            ("example.co.uk", "*.CO.UK"),
        ] {
            assert!(
                !matches_san(host, &[GeneralName::DNSName(pattern)]),
                "{pattern:?}"
            );
        }
    }

    #[test]
    fn ip_ids_require_exact_binary_sans_of_the_same_family() {
        let der = certificate(&["192.0.2.1", "2001:db8::1"]);
        let check = |reference| {
            profile(DomainValidation { reference }).evaluate(Negotiated(session(&der)), NOW)
        };
        for host in ["192.0.2.1", "2001:0db8:0:0:0:0:0:1"] {
            assert_eq!(check(host), Ok(Transport::Tls));
        }
        for host in [HOST, "192.0.2.2", "::ffff:192.0.2.1", "2001:db8::2"] {
            assert_eq!(check(host), Err(Rejection::NameMismatch));
        }
        for host in ["192.0.2.1", "192.0.2.01", "2001:db8::1"] {
            assert!(!matches_san(host, &[GeneralName::DNSName(host)]));
        }
        assert!(!matches_san(
            "192.0.2.1",
            &[GeneralName::DNSName("*.0.2.1")]
        ));
    }
}
