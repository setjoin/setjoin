//! In-memory downgrade checks for outbound SMTP on port 25. Check every
//! attempt before MAIL, including retries and pooled sessions. The caller
//! supplies fresh policy and handshake evidence for the same destination.
//!
//! Keep one ledger per trust context. STARTTLS, DANE and the strongest
//! accepted version follow the MX. MTA-STS enforcement follows the recipient
//! domain across MX changes. These local pins last for the ledger's lifetime,
//! independently of DNS and policy cache expiry. Only audit entries roll off.
#![forbid(unsafe_code)]

use crate::outbound::{mta_sts_policy as sts, tls_connector_profile as tls};
use rustls_pki_types::DnsName;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_PEERS: usize = 4096;
const MAX_DOMAINS: usize = 4096;
const MAX_LEAF_BYTES: usize = 65_536;
pub const MAX_AUDIT_ENTRIES: usize = 1024;

const TLS12: u16 = 0x0303;
const TLS13: u16 = 0x0304;

/// The same DNSSEC/TLSA lookup used by the handshake verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DanePolicy {
    Absent,
    /// Authenticated nonempty answer with no usable association. Require PKIX.
    TlsRequired,
    /// Authenticated usable records. Require a current verified association.
    AssociationRequired,
    LookupFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plaintext {
    Deny,
    /// Explicit connector approval for this attempt only.
    AllowIfUnpinned,
}

#[derive(Clone, Copy)]
pub enum Negotiation<'a> {
    /// A complete successful EHLO without STARTTLS.
    StartTlsAbsent,
    /// STARTTLS advertised but rejected, skipped or unsuccessful.
    UpgradeFailed,
    Negotiated {
        session: tls::TlsSession<'a>,
        /// Negotiated IANA cipher suite ID.
        cipher_suite: u16,
        /// True only for a verified association with the current TLSA RRset.
        dane_verified: bool,
    },
}

#[derive(Clone, Copy)]
pub struct Attempt<'a> {
    pub recipient_domain: &'a str,
    pub mx: &'a str,
    pub now_unix: i64,
    pub negotiation: Negotiation<'a>,
    pub dane: DanePolicy,
    /// Resolved policy, including any discovery or refresh failure.
    pub mta_sts: Result<Option<&'a sts::Policy>, sts::Failure>,
    /// Additional connector pin over the DER leaf, supplied on every attempt.
    pub certificate_pin: Option<[u8; 32]>,
    pub plaintext: Plaintext,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidDestination,
    PinCapacity,
    DaneLookupFailed,
    DaneDowngrade,
    DaneMismatch,
    StsLookupFailed(sts::Failure),
    StsDowngrade,
    UnauthorizedMx,
    StartTlsStripped,
    PlaintextDenied,
    UpgradeFailed,
    UnsupportedVersion,
    VersionDowngrade,
    DisallowedCipher,
    CertificateTooLarge,
    Certificate(tls::Rejection),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pins {
    pub require_tls: bool,
    pub starttls_seen: bool,
    pub require_dane: bool,
    pub enforce_sts: bool,
    pub minimum_version: Option<u16>,
}

/// No certificate bytes, pin material or free-form peer diagnostics.
#[derive(Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub now_unix: i64,
    pub recipient_domain: Option<String>,
    pub mx: Option<String>,
    pub dane: DanePolicy,
    pub mta_sts: Result<Option<sts::Mode>, sts::Failure>,
    pub starttls_advertised: bool,
    /// Negotiated IANA version and cipher suite, when available.
    pub negotiated: Option<(u16, u16)>,
    pub dane_verified: bool,
    pub certificate_pin_configured: bool,
    pub plaintext: Plaintext,
    pub before: Pins,
    pub after: Pins,
    pub decision: Result<tls::Transport, Rejection>,
}

#[derive(Default)]
pub struct TlsDowngradeLedger {
    peers: BTreeMap<String, PeerPins>,
    enforced_domains: BTreeSet<String>,
    audit: VecDeque<AuditEntry>,
}

#[derive(Clone, Copy, Default)]
struct PeerPins {
    starttls_seen: bool,
    require_dane: bool,
    minimum_version: Option<u16>,
}

fn canonical_name(name: &str) -> Option<String> {
    if name.len() > 254 {
        return None;
    }
    let host = name.strip_suffix('.').unwrap_or(name);
    if host.len() > 253
        || host.ends_with('.')
        || host.contains('_')
        || DnsName::try_from(host).is_err()
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

impl TlsDowngradeLedger {
    /// Oldest retained entry first. Dropping audit history never removes pins.
    pub fn audit(&self) -> impl DoubleEndedIterator<Item = &AuditEntry> + ExactSizeIterator {
        self.audit.iter()
    }

    fn pins(&self, domain: &str, mx: &str) -> Pins {
        let peer = self.peers.get(mx);
        let enforce_sts = self.enforced_domains.contains(domain);
        Pins {
            require_tls: peer.is_some() || enforce_sts,
            starttls_seen: peer.is_some_and(|p| p.starttls_seen),
            require_dane: peer.is_some_and(|p| p.require_dane),
            enforce_sts,
            minimum_version: peer.and_then(|p| p.minimum_version),
        }
    }

    /// Record both refusals and approvals. No refusal permits plaintext retry.
    pub fn record(&mut self, attempt: Attempt<'_>) -> Result<tls::Transport, Rejection> {
        let domain = canonical_name(attempt.recipient_domain);
        let mx = canonical_name(attempt.mx);
        let (advertised, negotiated, dane_verified) = match attempt.negotiation {
            Negotiation::StartTlsAbsent => (false, None, false),
            Negotiation::UpgradeFailed => (true, None, false),
            Negotiation::Negotiated {
                session,
                cipher_suite,
                dane_verified,
            } => (true, Some((session.version, cipher_suite)), dane_verified),
        };
        let mode = attempt.mta_sts.map(|policy| policy.map(sts::Policy::mode));
        let (before, decision, after) = if let (Some(domain), Some(mx)) = (&domain, &mx) {
            let before = self.pins(domain, mx);
            let result = self.evaluate(
                domain,
                mx,
                attempt,
                before,
                advertised,
                mode == Ok(Some(sts::Mode::Enforce)),
            );
            (before, result, self.pins(domain, mx))
        } else {
            (
                Pins::default(),
                Err(Rejection::InvalidDestination),
                Pins::default(),
            )
        };
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit.pop_front();
        }
        self.audit.push_back(AuditEntry {
            now_unix: attempt.now_unix,
            recipient_domain: domain,
            mx,
            dane: attempt.dane,
            mta_sts: mode,
            starttls_advertised: advertised,
            negotiated,
            dane_verified,
            certificate_pin_configured: attempt.certificate_pin.is_some(),
            plaintext: attempt.plaintext,
            before,
            after,
            decision,
        });
        decision
    }

    fn evaluate(
        &mut self,
        domain: &str,
        mx: &str,
        attempt: Attempt<'_>,
        before: Pins,
        advertised: bool,
        enforce: bool,
    ) -> Result<tls::Transport, Rejection> {
        // Remember independent requirements even when this attempt fails.
        // Never evict a pin to admit a new destination.
        let domains_full = !before.enforce_sts && self.enforced_domains.len() >= MAX_DOMAINS;
        if enforce && !before.enforce_sts && !domains_full {
            self.enforced_domains.insert(domain.to_owned());
        }
        if !self.peers.contains_key(mx) && self.peers.len() >= MAX_PEERS {
            return Err(Rejection::PinCapacity);
        }
        let association = attempt.dane == DanePolicy::AssociationRequired;
        if advertised || association || attempt.dane == DanePolicy::TlsRequired {
            let peer = self.peers.entry(mx.to_owned()).or_default();
            peer.starttls_seen |= advertised;
            peer.require_dane |= association;
        }
        if domains_full {
            return Err(Rejection::PinCapacity);
        }

        let policy = attempt.mta_sts.map_err(Rejection::StsLookupFailed)?;
        if before.enforce_sts && !enforce {
            return Err(Rejection::StsDowngrade);
        }
        if enforce && !policy.is_some_and(|p| p.matches_mx(mx)) {
            return Err(Rejection::UnauthorizedMx);
        }
        if attempt.dane == DanePolicy::LookupFailed {
            return Err(Rejection::DaneLookupFailed);
        }
        if before.require_dane && !association {
            return Err(Rejection::DaneDowngrade);
        }

        match attempt.negotiation {
            Negotiation::StartTlsAbsent => {
                if before.starttls_seen {
                    return Err(Rejection::StartTlsStripped);
                }
                if before.require_tls
                    || enforce
                    || attempt.dane != DanePolicy::Absent
                    || attempt.certificate_pin.is_some()
                    || attempt.plaintext != Plaintext::AllowIfUnpinned
                {
                    return Err(Rejection::PlaintextDenied);
                }
                Ok(tls::Transport::Plaintext)
            }
            Negotiation::UpgradeFailed => Err(Rejection::UpgradeFailed),
            Negotiation::Negotiated {
                session,
                cipher_suite,
                dane_verified,
            } => {
                check_suite(session.version, cipher_suite, before.minimum_version)?;
                if dane_verified != association {
                    return Err(Rejection::DaneMismatch);
                }
                if session.leaf_der.len() > MAX_LEAF_BYTES {
                    return Err(Rejection::CertificateTooLarge);
                }
                // DANE alone does not attest the MX hostname. Apply the same
                // strict SAN, CA and revocation checks on every accepted hop.
                let profile = tls::TlsConnectorProfile {
                    mode: tls::TlsMode::DomainValidation { reference: mx },
                    certificate_pin: attempt.certificate_pin,
                };
                let tls::Transport::Tls = profile
                    .evaluate(tls::TlsEvidence::Negotiated(session), attempt.now_unix)
                    .map_err(Rejection::Certificate)?
                else {
                    return Err(Rejection::PlaintextDenied);
                };
                let peer = self.peers.get_mut(mx).ok_or(Rejection::PinCapacity)?;
                peer.minimum_version = Some(session.version);
                Ok(tls::Transport::Tls)
            }
        }
    }
}

fn check_suite(version: u16, cipher: u16, minimum: Option<u16>) -> Result<(), Rejection> {
    // TLS 1.2 ECDHE with AES-GCM or ChaCha20-Poly1305, and the three
    // TLS 1.3 suites supported by the outbound rustls client.
    let allowed = match version {
        TLS12 => matches!(cipher, 0xc02b | 0xc02c | 0xc02f | 0xc030 | 0xcca8 | 0xcca9),
        TLS13 => matches!(cipher, 0x1301..=0x1303),
        _ => return Err(Rejection::UnsupportedVersion),
    };
    if minimum.is_some_and(|floor| version < floor) {
        return Err(Rejection::VersionDowngrade);
    }
    if !allowed {
        return Err(Rejection::DisallowedCipher);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use tls::Transport::{Plaintext as Cleartext, Tls};

    const MX: &str = "mx.example.test";

    fn attempt() -> Attempt<'static> {
        Attempt {
            recipient_domain: "example.test",
            mx: MX,
            now_unix: 1_750_000_000,
            negotiation: Negotiation::StartTlsAbsent,
            dane: DanePolicy::Absent,
            mta_sts: Ok(None),
            certificate_pin: None,
            plaintext: Plaintext::Deny,
        }
    }

    fn approved() -> Attempt<'static> {
        Attempt {
            plaintext: Plaintext::AllowIfUnpinned,
            ..attempt()
        }
    }

    fn certificate(name: &str) -> Vec<u8> {
        rcgen::generate_simple_self_signed(vec![name.to_owned()])
            .unwrap()
            .cert
            .der()
            .to_vec()
    }

    fn negotiated(
        leaf_der: &[u8],
        version: u16,
        cipher_suite: u16,
        dane_verified: bool,
    ) -> Attempt<'_> {
        Attempt {
            negotiation: Negotiation::Negotiated {
                session: tls::TlsSession {
                    version,
                    leaf_der,
                    ca_verified: true,
                    revocation: tls::RevocationStatus::Good,
                },
                cipher_suite,
                dane_verified,
            },
            ..attempt()
        }
    }

    #[test]
    fn approval_is_per_attempt_and_never_excuses_a_failed_or_stripped_upgrade() {
        let mut ledger = TlsDowngradeLedger::default();
        assert_eq!(ledger.record(approved()), Ok(Cleartext));
        assert_eq!(ledger.record(attempt()), Err(Rejection::PlaintextDenied));
        let failed = Attempt {
            negotiation: Negotiation::UpgradeFailed,
            ..approved()
        };
        assert_eq!(ledger.record(failed), Err(Rejection::UpgradeFailed));
        let retry = Attempt {
            mx: "MX.EXAMPLE.TEST.",
            recipient_domain: "other.test",
            ..approved()
        };
        assert_eq!(ledger.record(retry), Err(Rejection::StartTlsStripped));
        assert_eq!(
            ledger.record(Attempt {
                mx: "other.test",
                ..approved()
            }),
            Ok(Cleartext)
        );
        let failure = ledger.audit().nth(2).unwrap();
        assert!(!failure.before.require_tls);
        assert!(failure.after.require_tls);
        assert!(failure.starttls_advertised);
        assert_eq!(failure.after.minimum_version, None);
        let stripped = ledger.audit().nth(3).unwrap();
        assert_eq!(stripped.mx.as_deref(), Some(MX));
        assert_eq!(stripped.before, failure.after);
        assert_eq!(stripped.decision, Err(Rejection::StartTlsStripped));
    }

    #[test]
    fn policy_without_starttls_history_blocks_plaintext_without_claiming_stripping() {
        let mut ledger = TlsDowngradeLedger::default();
        let policy = Attempt {
            dane: DanePolicy::TlsRequired,
            ..approved()
        };
        assert_eq!(ledger.record(policy), Err(Rejection::PlaintextDenied));
        assert_eq!(ledger.record(approved()), Err(Rejection::PlaintextDenied));
        let retry = ledger.audit().last().unwrap();
        assert!(retry.before.require_tls);
        assert!(!retry.before.starttls_seen);
    }

    #[test]
    fn only_known_version_suite_pairs_pass() {
        let leaf = certificate(MX);
        let mut ledger = TlsDowngradeLedger::default();
        for version in [0, 0x0300, 0x0301, 0x0302, 0x0305, u16::MAX] {
            assert_eq!(
                ledger.record(negotiated(&leaf, version, 0xc02f, false)),
                Err(Rejection::UnsupportedVersion)
            );
        }
        for (version, suite) in [
            (TLS12, 0),
            (TLS12, 0x0005),
            (TLS12, 0x002f),
            (TLS12, 0x009c),
            (TLS12, 0xc013),
            (TLS12, 0x1301),
            (TLS13, 0xc02f),
            (TLS13, 0x1305),
            (TLS13, 0xffff),
        ] {
            assert_eq!(
                ledger.record(negotiated(&leaf, version, suite, false)),
                Err(Rejection::DisallowedCipher)
            );
        }
        for suite in [0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9] {
            assert_eq!(
                ledger.record(negotiated(&leaf, TLS12, suite, false)),
                Ok(Tls)
            );
        }
        for suite in [0x1301, 0x1302, 0x1303] {
            assert_eq!(
                ledger.record(negotiated(&leaf, TLS13, suite, false)),
                Ok(Tls)
            );
        }
        assert_eq!(
            ledger.record(negotiated(&leaf, TLS12, 0xc02f, false)),
            Err(Rejection::VersionDowngrade)
        );
        assert_eq!(ledger.record(approved()), Err(Rejection::StartTlsStripped));
        let last = ledger.audit().last().unwrap();
        assert_eq!(last.after.minimum_version, Some(TLS13));
    }

    #[test]
    fn failed_identity_and_leaf_pin_checks_cannot_raise_or_clear_the_version_pin() {
        let mut ledger = TlsDowngradeLedger::default();
        let wrong = certificate("elsewhere.example.test");
        let leaf = certificate(MX);
        let pin = Some(Sha256::digest(&leaf).into());
        assert_eq!(
            ledger.record(Attempt {
                dane: DanePolicy::AssociationRequired,
                ..negotiated(&wrong, TLS13, 0x1301, true)
            }),
            Err(Rejection::Certificate(tls::Rejection::NameMismatch))
        );
        let mut valid = Attempt {
            dane: DanePolicy::AssociationRequired,
            certificate_pin: pin,
            ..negotiated(&leaf, TLS12, 0xc02f, true)
        };
        assert_eq!(ledger.record(valid), Ok(Tls));
        valid.certificate_pin = Some([0; 32]);
        assert_eq!(
            ledger.record(valid),
            Err(Rejection::Certificate(tls::Rejection::PinMismatch))
        );
        assert_eq!(
            ledger.audit().last().unwrap().after.minimum_version,
            Some(TLS12)
        );
        assert_eq!(
            TlsDowngradeLedger::default().record(Attempt {
                certificate_pin: pin,
                ..approved()
            }),
            Err(Rejection::PlaintextDenied)
        );
    }

    #[test]
    fn dane_demands_current_proof_and_survives_missing_or_unusable_records() {
        let leaf = certificate(MX);
        let mut ledger = TlsDowngradeLedger::default();
        let pkix = negotiated(&leaf, TLS13, 0x1302, false);
        let verified = negotiated(&leaf, TLS13, 0x1302, true);
        let required = DanePolicy::AssociationRequired;
        assert_eq!(
            ledger.record(Attempt {
                dane: DanePolicy::LookupFailed,
                ..approved()
            }),
            Err(Rejection::DaneLookupFailed)
        );
        assert_eq!(
            ledger.record(Attempt {
                dane: DanePolicy::TlsRequired,
                ..approved()
            }),
            Err(Rejection::PlaintextDenied)
        );
        assert_eq!(
            ledger.record(Attempt {
                dane: DanePolicy::TlsRequired,
                ..pkix
            }),
            Ok(Tls)
        );
        assert_eq!(ledger.record(verified), Err(Rejection::DaneMismatch));
        assert_eq!(
            ledger.record(Attempt {
                dane: required,
                ..pkix
            }),
            Err(Rejection::DaneMismatch)
        );
        assert_eq!(
            ledger.record(Attempt {
                dane: required,
                ..verified
            }),
            Ok(Tls)
        );
        assert_eq!(ledger.record(pkix), Err(Rejection::DaneDowngrade));
        assert_eq!(
            ledger.record(Attempt {
                dane: DanePolicy::TlsRequired,
                ..pkix
            }),
            Err(Rejection::DaneDowngrade)
        );
        assert_eq!(ledger.record(approved()), Err(Rejection::DaneDowngrade));
        assert_eq!(
            ledger.record(Attempt {
                dane: required,
                ..verified
            }),
            Ok(Tls)
        );
    }

    #[test]
    fn sts_follows_domain_across_mx_changes_even_after_unsuccessful_delivery() {
        let enforce =
            sts::Policy::parse("version: STSv1\nmode: enforce\nmx: mx.example.test\nmax_age: 600")
                .unwrap();
        let testing =
            sts::Policy::parse("version: STSv1\nmode: testing\nmx: mx.example.test\nmax_age: 600")
                .unwrap();
        let mut ledger = TlsDowngradeLedger::default();
        let test = Attempt {
            mta_sts: Ok(Some(&testing)),
            ..approved()
        };
        assert_eq!(ledger.record(test), Ok(Cleartext));
        let strict = Attempt {
            mta_sts: Ok(Some(&enforce)),
            ..approved()
        };
        assert_eq!(ledger.record(strict), Err(Rejection::PlaintextDenied));
        assert_eq!(ledger.record(test), Err(Rejection::StsDowngrade));
        let alternate = Attempt {
            recipient_domain: "EXAMPLE.TEST.",
            mx: "backup.example.test",
            ..approved()
        };
        assert_eq!(ledger.record(alternate), Err(Rejection::StsDowngrade));
        assert_eq!(
            ledger.record(Attempt {
                mta_sts: strict.mta_sts,
                ..alternate
            }),
            Err(Rejection::UnauthorizedMx)
        );
        let failure = sts::Failure::StsPolicyFetchError;
        assert_eq!(
            ledger.record(Attempt {
                mta_sts: Err(failure),
                ..alternate
            }),
            Err(Rejection::StsLookupFailed(failure))
        );
        assert_eq!(
            ledger.record(Attempt {
                recipient_domain: "independent.test",
                ..alternate
            }),
            Ok(Cleartext)
        );
        let leaf = certificate(MX);
        assert_eq!(
            ledger.record(Attempt {
                mta_sts: strict.mta_sts,
                dane: DanePolicy::AssociationRequired,
                ..negotiated(&leaf, TLS13, 0x1303, true)
            }),
            Ok(Tls)
        );
        let entry = ledger.audit().last().unwrap();
        assert!(entry.after.enforce_sts && entry.after.require_dane);
        assert_eq!(entry.negotiated, Some((TLS13, 0x1303)));
    }

    #[test]
    fn rejects_malformed_names_and_bounds_certificate_input() {
        let mut ledger = TlsDowngradeLedger::default();
        for name in [
            "",
            ".",
            "bad..test",
            "bad.test..",
            "*.test",
            "bad_name.test",
            "-mx.test",
            "mx.example.test\r\n",
            "user@example.test",
            &"a".repeat(255),
            &format!("{}.test", "a".repeat(64)),
        ] {
            assert_eq!(
                ledger.record(Attempt {
                    mx: name,
                    ..approved()
                }),
                Err(Rejection::InvalidDestination)
            );
            assert_eq!(ledger.audit().last().unwrap().mx, None);
            assert_eq!(
                ledger.record(Attempt {
                    recipient_domain: name,
                    ..approved()
                }),
                Err(Rejection::InvalidDestination)
            );
        }
        let oversized = vec![0; MAX_LEAF_BYTES + 1];
        assert_eq!(
            ledger.record(negotiated(&oversized, TLS13, 0x1301, false)),
            Err(Rejection::CertificateTooLarge)
        );
        assert_eq!(
            ledger.record(negotiated(&[], TLS13, 0x1301, false)),
            Err(Rejection::Certificate(tls::Rejection::InvalidCertificate))
        );
    }

    #[test]
    fn bounded_history_and_full_tables_never_evict_protections() {
        let mut ledger = TlsDowngradeLedger::default();
        let failed = Attempt {
            negotiation: Negotiation::UpgradeFailed,
            ..approved()
        };
        for i in 0..MAX_PEERS {
            let mx = format!("mx{i}.example.test");
            assert_eq!(
                ledger.record(Attempt { mx: &mx, ..failed }),
                Err(Rejection::UpgradeFailed)
            );
        }
        assert_eq!(ledger.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(ledger.record(failed), Err(Rejection::PinCapacity));
        assert_eq!(ledger.record(approved()), Err(Rejection::PinCapacity));
        let first = Attempt {
            mx: "mx0.example.test",
            ..approved()
        };
        assert_eq!(ledger.record(first), Err(Rejection::StartTlsStripped));
        assert_eq!(ledger.peers.len(), MAX_PEERS);
        let policy =
            sts::Policy::parse("version: STSv1\nmode: enforce\nmx: *.example.test\nmax_age: 600")
                .unwrap();
        for i in 0..MAX_DOMAINS {
            let domain = format!("d{i}.test");
            assert_eq!(
                ledger.record(Attempt {
                    recipient_domain: &domain,
                    mta_sts: Ok(Some(&policy)),
                    ..first
                }),
                Err(Rejection::StartTlsStripped)
            );
        }
        assert_eq!(ledger.record(first), Err(Rejection::PinCapacity));
        assert_eq!(
            ledger.record(Attempt {
                recipient_domain: "d0.test",
                ..first
            }),
            Err(Rejection::StsDowngrade)
        );
        assert_eq!(ledger.enforced_domains.len(), MAX_DOMAINS);
        assert_eq!(ledger.audit().len(), MAX_AUDIT_ENTRIES);
    }
}
