//! Strict SMTP DANE profile for port 25 (RFC 7672). Check before MAIL, including
//! on pool reuse. A rejection defers delivery and forbids plaintext retry.
//! The caller supplies fresh, complete answers from a trusted validating
//! resolver over a protected channel. Never trust AD from an arbitrary peer.
#![forbid(unsafe_code)]

use crate::outbound::{
    dane,
    transport::{TlsaAnswer, TlsaRecord},
};
use rustls_pki_types::{CertificateDer, DnsName, ServerName, UnixTime};
use std::time::Duration;
use x509_parser::prelude::{parse_x509_certificate, FromDer, SubjectPublicKeyInfo};

const SERVICE: &str = "_25._tcp.";
const MAX_RECORDS: usize = 32;
const MAX_CHAIN: usize = 8;
const MAX_CERT_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MatchingPolicy {
    #[default]
    RequireHash,
    AllowFull,
}

#[derive(Clone, Copy)]
pub enum Transport<'a> {
    /// A complete EHLO response omitted STARTTLS.
    StartTlsUnavailable,
    /// Advertised but skipped, rejected or failed, including plaintext retry.
    UpgradeFailed,
    /// The completed handshake proved possession of the leaf key. Supply the
    /// negotiated IANA version and the actual peer certificates, leaf first.
    Negotiated {
        version: u16,
        chain: &'a [CertificateDer<'a>],
    },
}

#[derive(Clone, Copy)]
pub struct Attempt<'a> {
    pub recipient_domain: &'a str,
    /// Actual connection target, possibly outside the recipient domain.
    pub mx: &'a str,
    /// DNSSEC authenticated the route from this recipient domain to this MX.
    pub mx_authenticated: bool,
    /// Owner of the supplied RRset or the authenticated negative answer.
    pub tlsa_owner: &'a str,
    pub now_unix: i64,
    pub transport: Transport<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// No DANE assertion. The connector and MTA-STS policies still apply.
    AuthenticatedAbsence,
    Verified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidTime,
    InvalidDestination,
    WrongOwner,
    DnssecRequired,
    LookupFailed,
    TooManyRecords,
    UnsupportedUsage,
    UnsupportedSelector,
    UnsupportedMatchingType,
    HashRequired,
    InvalidAssociation,
    StartTlsRequired,
    UpgradeFailed,
    UnsupportedVersion,
    InvalidChain,
    AssociationMismatch,
}

fn hostname(input: &str) -> Option<&str> {
    let host = input.strip_suffix('.').unwrap_or(input);
    if host.len() > 253 || !host.contains('.') || host.ends_with('.') || host.contains('_') {
        return None;
    }
    DnsName::try_from(host).ok()?;
    // reqwest re-exports Url. HTTPS invokes the same special-host parser as
    // url::Host::parse, rejecting malformed A-labels and detecting hex IPv4.
    let url = reqwest::Url::parse(&format!("https://{host}")).ok()?;
    url.domain()?.eq_ignore_ascii_case(host).then_some(host)
}

fn complete_certificate(der: &[u8]) -> bool {
    matches!(parse_x509_certificate(der), Ok(([], _)))
}

fn policy(
    mut records: Vec<TlsaRecord>,
    matching: MatchingPolicy,
) -> Result<dane::Policy, Rejection> {
    if records.len() > MAX_RECORDS {
        return Err(Rejection::TooManyRecords);
    }
    // Check the entire set before matching. The shared verifier also supports
    // PKIX usages and filters unknown records, both forbidden in this profile.
    let mut bytes = 0_usize;
    for record in &records {
        if !matches!(record.usage, 2 | 3) {
            return Err(Rejection::UnsupportedUsage);
        }
        if !matches!(record.selector, 0 | 1) {
            return Err(Rejection::UnsupportedSelector);
        }
        let len = record.association.len();
        // Bound aggregate RDATA to a single DNS message, including the three
        // TLSA parameter octets per record.
        bytes = bytes
            .checked_add(3)
            .and_then(|n| n.checked_add(len))
            .ok_or(Rejection::InvalidAssociation)?;
        if bytes > usize::from(u16::MAX) {
            return Err(Rejection::InvalidAssociation);
        }
        let valid = match record.matching {
            0 if matching == MatchingPolicy::RequireHash => return Err(Rejection::HashRequired),
            0 if record.selector == 0 => complete_certificate(&record.association),
            0 => matches!(
                SubjectPublicKeyInfo::from_der(&record.association),
                Ok(([], _))
            ),
            1 => len == 32,
            2 => len == 64,
            _ => return Err(Rejection::UnsupportedMatchingType),
        };
        if !valid {
            return Err(Rejection::InvalidAssociation);
        }
    }
    // RFC 7671 digest agility applies independently to each usage/selector.
    // Keep all rollover pins of the preferred digest, plus permitted Full pins.
    for pair in [(2, 0), (2, 1), (3, 0), (3, 1)] {
        if records
            .iter()
            .any(|r| (r.usage, r.selector) == pair && r.matching == 2)
        {
            records.retain(|r| (r.usage, r.selector) != pair || r.matching != 1);
        }
    }
    Ok(dane::Policy::new(records))
}

/// Verify one attempt against the exact answer used for this MX. Pass
/// `None` for timeouts, truncation or resolver failure. Only authenticated
/// NODATA or NXDOMAIN can yield `AuthenticatedAbsence`.
pub fn verify(
    attempt: Attempt<'_>,
    answer: Option<TlsaAnswer>,
    matching: MatchingPolicy,
    trust: &dane::Trust,
) -> Result<Decision, Rejection> {
    let seconds = u64::try_from(attempt.now_unix).map_err(|_| Rejection::InvalidTime)?;
    hostname(attempt.recipient_domain).ok_or(Rejection::InvalidDestination)?;
    let mx = hostname(attempt.mx).ok_or(Rejection::InvalidDestination)?;
    let owner = attempt
        .tlsa_owner
        .strip_suffix('.')
        .unwrap_or(attempt.tlsa_owner);
    if owner.len() > 253 || !owner.eq_ignore_ascii_case(&format!("{SERVICE}{mx}")) {
        return Err(Rejection::WrongOwner);
    }
    let answer = answer.ok_or(Rejection::LookupFailed)?;
    if !attempt.mx_authenticated || !answer.authenticated {
        return Err(Rejection::DnssecRequired);
    }
    match answer.rcode {
        0 => {}
        3 if answer.records.is_empty() => {}
        _ => return Err(Rejection::LookupFailed),
    }
    let chain = match attempt.transport {
        Transport::UpgradeFailed => return Err(Rejection::UpgradeFailed),
        Transport::StartTlsUnavailable if !answer.records.is_empty() => {
            return Err(Rejection::StartTlsRequired);
        }
        Transport::StartTlsUnavailable => return Ok(Decision::AuthenticatedAbsence),
        Transport::Negotiated {
            version: 0x0303 | 0x0304,
            chain,
        } => chain,
        Transport::Negotiated { .. } => return Err(Rejection::UnsupportedVersion),
    };
    if answer.records.is_empty() {
        return Ok(Decision::AuthenticatedAbsence);
    }
    let policy = policy(answer.records, matching)?;
    let (leaf, intermediates) = chain.split_first().ok_or(Rejection::InvalidChain)?;
    if chain.len() > MAX_CHAIN
        || chain
            .iter()
            .any(|cert| cert.len() > MAX_CERT_BYTES || !complete_certificate(cert))
    {
        return Err(Rejection::InvalidChain);
    }
    let name = ServerName::try_from(mx).map_err(|_| Rejection::InvalidDestination)?;
    let now = UnixTime::since_unix_epoch(Duration::from_secs(seconds));
    // Trust::verify uses ConstantTimeEq on DER/SPKI or its SHA-256/SHA-512
    // digest. Usage 3 pins only the leaf. Usage 2 must also validate the path
    // and MX name with the matching non-leaf as the sole trust anchor.
    match trust.verify(Some(&policy), leaf, intermediates, &name, now) {
        Ok(true) => Ok(Decision::Verified),
        Ok(false) | Err(_) => Err(Rejection::AssociationMismatch),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PublicKeyData};
    use sha2::{Digest, Sha256, Sha512};
    use Decision::{AuthenticatedAbsence, Verified};
    use MatchingPolicy::{AllowFull, RequireHash};

    const MX: &str = "mx.provider.test";
    const BASE: Attempt<'static> = Attempt {
        recipient_domain: "Recipient.TEST.",
        mx: "MX.Provider.test.",
        mx_authenticated: true,
        tlsa_owner: "_25._TCP.mx.provider.test",
        now_unix: 1_750_000_000,
        transport: Transport::StartTlsUnavailable,
    };

    fn tls<'a>(chain: &'a [CertificateDer<'a>]) -> Attempt<'a> {
        Attempt {
            transport: Transport::Negotiated {
                version: 0x0304,
                chain,
            },
            ..BASE
        }
    }

    fn answer(records: Vec<TlsaRecord>) -> TlsaAnswer {
        TlsaAnswer {
            authenticated: true,
            rcode: 0,
            records,
        }
    }

    fn pin(usage: u8, selector: u8, matching: u8, data: &[u8]) -> TlsaRecord {
        let association = match matching {
            1 => Sha256::digest(data).to_vec(),
            2 => Sha512::digest(data).to_vec(),
            _ => data.to_vec(),
        };
        TlsaRecord {
            usage,
            selector,
            matching,
            association,
        }
    }

    fn check(attempt: Attempt<'_>, records: Vec<TlsaRecord>) -> Result<Decision, Rejection> {
        verify(
            attempt,
            Some(answer(records)),
            RequireHash,
            &dane::Trust::new(vec![]),
        )
    }

    struct Peer {
        leaf: CertificateDer<'static>,
        leaf_spki: Vec<u8>,
        ca: CertificateDer<'static>,
        ca_spki: Vec<u8>,
    }

    fn peer() -> Peer {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let ca = params.self_signed(&key).unwrap();
        let ca_spki = key.subject_public_key_info();
        let issuer = Issuer::new(params, key);
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec![MX.to_owned()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        Peer {
            leaf: leaf.der().to_vec().into(),
            leaf_spki: leaf_key.subject_public_key_info(),
            ca: ca.der().to_vec().into(),
            ca_spki,
        }
    }

    #[test]
    fn authenticated_absence_is_distinct_from_dns_failures() {
        let trust = dane::Trust::new(vec![]);
        let lookup = |answer| verify(BASE, answer, RequireHash, &trust);
        assert_eq!(lookup(None), Err(Rejection::LookupFailed));
        for rcode in [0, 3] {
            let mut empty = answer(vec![]);
            empty.rcode = rcode;
            assert_eq!(lookup(Some(empty.clone())), Ok(AuthenticatedAbsence));
            empty.authenticated = false;
            assert_eq!(lookup(Some(empty)), Err(Rejection::DnssecRequired));
        }
        for rcode in [1, 2, 5, u16::MAX] {
            let bad = TlsaAnswer {
                rcode,
                ..answer(vec![])
            };
            assert_eq!(lookup(Some(bad)), Err(Rejection::LookupFailed));
        }
        let mut positive = answer(vec![pin(3, 0, 1, b"cert")]);
        positive.rcode = 3;
        assert_eq!(lookup(Some(positive.clone())), Err(Rejection::LookupFailed));
        positive.rcode = 0;
        positive.authenticated = false;
        assert_eq!(lookup(Some(positive)), Err(Rejection::DnssecRequired));
        let insecure = Attempt {
            mx_authenticated: false,
            ..BASE
        };
        assert_eq!(check(insecure, vec![]), Err(Rejection::DnssecRequired));
        let invalid = Attempt {
            now_unix: -1,
            ..BASE
        };
        assert_eq!(
            verify(invalid, None, RequireHash, &trust),
            Err(Rejection::InvalidTime)
        );
    }

    #[test]
    fn only_canonical_dns_hosts_and_the_exact_smtp_owner_are_accepted() {
        for name in [
            "",
            ".",
            "localhost",
            "a..test",
            "a.test..",
            "a.test ",
            "-a.test",
            "a-.test",
            "a_.test",
            "mx.test:25",
            "a@test.test",
            "a.test/path",
            "a\tt.test",
            "a\u{200b}.test",
            "a\u{202e}.test",
            "a\u{e0001}.test",
            "xn--a.test",
            "192.0.2.1",
            "0xc0.0x00.0x02.0x01",
            "0xc0000201",
            "[2001:db8::1]",
            &format!("{}.test", "a".repeat(64)),
        ] {
            for attempt in [
                Attempt { mx: name, ..BASE },
                Attempt {
                    recipient_domain: name,
                    ..BASE
                },
            ] {
                assert_eq!(check(attempt, vec![]), Err(Rejection::InvalidDestination));
            }
        }
        for tlsa_owner in [
            "_25._tcp.other.test",
            "_465._tcp.mx.provider.test",
            "_25._udp.mx.provider.test",
            "_25._tcp.mx.provider.test..",
        ] {
            assert_eq!(
                check(Attempt { tlsa_owner, ..BASE }, vec![]),
                Err(Rejection::WrongOwner)
            );
        }
        let idn = Attempt {
            mx: "xn--bcher-kva.test",
            tlsa_owner: "_25._tcp.XN--BCHER-KVA.test.",
            ..BASE
        };
        assert_eq!(check(idn, vec![]), Ok(AuthenticatedAbsence));
    }

    #[test]
    fn no_plaintext_or_failed_upgrade_fallback() {
        for record in [pin(3, 1, 1, b"key"), pin(255, 0, 0, &[])] {
            assert_eq!(
                check(BASE, vec![record.clone()]),
                Err(Rejection::StartTlsRequired)
            );
            let failed = Attempt {
                transport: Transport::UpgradeFailed,
                ..BASE
            };
            assert_eq!(check(failed, vec![record]), Err(Rejection::UpgradeFailed));
            assert_eq!(check(failed, vec![]), Err(Rejection::UpgradeFailed));
        }
        for version in [0, 0x0302, 0x0305] {
            let transport = Transport::Negotiated {
                version,
                chain: &[],
            };
            assert_eq!(
                check(Attempt { transport, ..BASE }, vec![pin(3, 0, 1, b"x")]),
                Err(Rejection::UnsupportedVersion)
            );
        }
    }

    #[test]
    fn dane_ee_selects_only_the_leaf_or_its_spki_and_full_requires_opt_in() {
        let peer = peer();
        let chain = [peer.leaf, peer.ca];
        let attempt = tls(&chain);
        let trust = dane::Trust::new(vec![]);
        for (selector, data) in [(0, chain[0].as_ref()), (1, peer.leaf_spki.as_slice())] {
            for matching in [1, 2] {
                let valid = pin(3, selector, matching, data);
                let mut wrong = valid.clone();
                *wrong.association.last_mut().unwrap() ^= 1;
                assert_eq!(
                    check(attempt, vec![wrong.clone()]),
                    Err(Rejection::AssociationMismatch)
                );
                assert_eq!(check(attempt, vec![wrong, valid]), Ok(Verified));
                let swapped = pin(3, 1 - selector, matching, data);
                assert_eq!(
                    check(attempt, vec![swapped]),
                    Err(Rejection::AssociationMismatch)
                );
            }
            let mut raw = pin(3, selector, 0, data);
            assert_eq!(
                check(attempt, vec![raw.clone()]),
                Err(Rejection::HashRequired)
            );
            assert_eq!(
                verify(attempt, Some(answer(vec![raw.clone()])), AllowFull, &trust),
                Ok(Verified)
            );
            raw.association.push(0);
            assert_eq!(
                verify(attempt, Some(answer(vec![raw])), AllowFull, &trust),
                Err(Rejection::InvalidAssociation)
            );
        }
        assert_eq!(
            check(attempt, vec![pin(3, 0, 1, &chain[1])]),
            Err(Rejection::AssociationMismatch)
        );
    }

    #[test]
    fn dane_ta_requires_linkage_and_name_even_when_the_anchor_matches() {
        let issued = peer();
        let unrelated = peer().ca;
        let chain = [issued.leaf, issued.ca, unrelated];
        let attempt = tls(&chain);
        let ca = pin(2, 0, 1, &chain[1]);
        assert_eq!(check(attempt, vec![ca.clone()]), Ok(Verified));
        assert_eq!(
            check(attempt, vec![pin(2, 1, 2, &issued.ca_spki)]),
            Ok(Verified)
        );
        for index in [0, 2] {
            assert_eq!(
                check(attempt, vec![pin(2, 0, 1, &chain[index])]),
                Err(Rejection::AssociationMismatch)
            );
        }
        let wrong = Attempt {
            mx: "other.test",
            tlsa_owner: "_25._tcp.other.test",
            ..attempt
        };
        assert_eq!(check(wrong, vec![ca]), Err(Rejection::AssociationMismatch));
        assert_eq!(check(wrong, vec![pin(3, 0, 1, &chain[0])]), Ok(Verified));
    }

    #[test]
    fn sha512_preference_is_scoped_to_usage_and_selector() {
        let peer = peer();
        let chain = [peer.leaf];
        let weaker = pin(3, 0, 1, &chain[0]);
        for (usage, selector) in [(2, 0), (3, 1)] {
            assert_eq!(
                check(
                    tls(&chain),
                    vec![weaker.clone(), pin(usage, selector, 2, b"x")]
                ),
                Ok(Verified)
            );
        }
        assert_eq!(
            check(tls(&chain), vec![weaker, pin(3, 0, 2, b"x")]),
            Err(Rejection::AssociationMismatch)
        );
    }

    #[test]
    fn a_valid_pin_cannot_hide_an_invalid_record() {
        let chain = [peer().leaf];
        let valid = pin(3, 0, 1, &chain[0]);
        for (usage, selector, matching, len, reason) in [
            (0, 0, 1, 32, Rejection::UnsupportedUsage),
            (1, 1, 2, 64, Rejection::UnsupportedUsage),
            (4, 0, 1, 32, Rejection::UnsupportedUsage),
            (3, 2, 1, 32, Rejection::UnsupportedSelector),
            (3, 1, 3, 64, Rejection::UnsupportedMatchingType),
            (3, 0, 0, 1, Rejection::HashRequired),
            (3, 0, 1, 0, Rejection::InvalidAssociation),
            (3, 0, 1, 31, Rejection::InvalidAssociation),
            (3, 0, 1, 33, Rejection::InvalidAssociation),
            (2, 1, 2, 63, Rejection::InvalidAssociation),
            (2, 1, 2, 65, Rejection::InvalidAssociation),
        ] {
            let bad = TlsaRecord {
                usage,
                selector,
                matching,
                association: vec![0; len],
            };
            assert_eq!(check(tls(&chain), vec![valid.clone(), bad]), Err(reason));
        }
        assert_eq!(
            check(tls(&chain), vec![valid; MAX_RECORDS + 1]),
            Err(Rejection::TooManyRecords)
        );
        for raw in [vec![], vec![0; 65_533]] {
            let records = vec![pin(3, 0, 0, &raw); 2];
            assert!(matches!(
                policy(records, AllowFull),
                Err(Rejection::InvalidAssociation)
            ));
        }
    }

    #[test]
    fn malformed_or_oversized_chains_fail_before_matching() {
        let leaf = peer().leaf;
        let mut trailing = leaf.to_vec();
        trailing.push(0);
        let record = pin(3, 1, 1, b"x");
        for chain in [
            vec![],
            vec![trailing.into()],
            vec![vec![0; MAX_CERT_BYTES + 1].into()],
            vec![leaf; MAX_CHAIN + 1],
        ] {
            assert_eq!(
                check(tls(&chain), vec![record.clone()]),
                Err(Rejection::InvalidChain)
            );
        }
    }
}
