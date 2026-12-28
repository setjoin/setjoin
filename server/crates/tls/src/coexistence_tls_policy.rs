//! Strict outbound Exchange coexistence admission (#1565, #1552).
//!
//! Keep one policy per tenant, connector and destination across retries and
//! connection reuse. Check before MAIL or each HTTPS request, including redirects.
//! A refusal never permits plaintext or a weaker retry. The host owns discovery,
//! certificate verification and the handshake. Supply fresh, locally verified
//! evidence for the same route and connection, never peer assertions.
//!
//! Retain learned requirements for the route's lifetime. When changing MX,
//! carry forward domain-wide MTA-STS enforcement in the connector configuration.
#![forbid(unsafe_code)]

use crate::{
    cipher_suite_floor_guard::{CipherSuiteFloor, FloorError, Mode},
    sni_hostname_policy_guard::dns_name,
};
use rustls::{CipherSuite, ProtocolVersion};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799; // End of X.509 year 9999.
const MAX_STS_AGE_SECONDS: i64 = 31_557_600; // RFC 8461, section 3.2.
const MAX_MX_PATTERNS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaneMode {
    /// Only authenticated absence permits PKIX alone.
    IfPresent,
    Required,
}

#[derive(Clone, Copy)]
pub enum Route<'a> {
    Smtp {
        recipient_domain: &'a str,
        require_mta_sts: bool,
        dane: DaneMode,
    },
    Https,
}

/// A current DNSSEC/TLSA verdict for this MX and the actual peer chain.
/// Even a verified association cannot replace the connector's PKIX checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dane {
    AuthenticatedAbsence,
    Verified,
    Mismatch,
    /// Includes bogus or insecure answers, unusable records and lookup errors.
    Indeterminate,
}

/// Authenticated, parsed STSv1 policy. Times are UTC Unix seconds, with
/// an exclusive expiry. Supply the complete MX list without truncation.
/// This connector accepts up to 256 patterns and one year of validity.
#[derive(Clone, Copy)]
pub struct MxPolicy<'a> {
    pub domain: &'a str,
    pub patterns: &'a [&'a str],
    pub valid_from: i64,
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub enum MtaSts<'a> {
    /// Confirmed absence or an explicit mode of none.
    None,
    Testing(MxPolicy<'a>),
    Enforce(MxPolicy<'a>),
    LookupFailed,
}

/// Attest only a trusted server chain, a good revocation result and a
/// matching DNS SAN. Use UTC Unix seconds and an exclusive expiry. Preserve
/// the original validity window on resumption.
#[derive(Clone, Copy)]
pub struct VerifiedPeer<'a> {
    pub hostname: &'a str,
    pub valid_from: i64,
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub enum Handshake<'a> {
    Plaintext,
    StartTlsUnavailable,
    Failed,
    Downgraded,
    /// Completed handshake only. Use the negotiated version and suite.
    Established {
        version: ProtocolVersion,
        suite: CipherSuite,
        peer: Option<VerifiedPeer<'a>>,
    },
}

#[derive(Clone, Copy)]
pub enum Attempt<'a> {
    Smtp {
        /// Success requires a completed STARTTLS upgrade on this connection.
        starttls: Handshake<'a>,
        mta_sts: MtaSts<'a>,
        dane: Dane,
    },
    Https(Handshake<'a>),
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    Allow,
    /// MTA-STS testing only. The strict transport checks still passed.
    ReportMxMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidRoute,
    InvalidClock,
    TransportMismatch,
    TlsRequired,
    HandshakeFailed,
    Downgraded,
    Floor(FloorError),
    UnverifiedPeer,
    InvalidMtaSts,
    MtaStsRequired,
    UnauthorizedMx,
    DaneRequired,
    DaneMismatch,
    DaneIndeterminate,
}

fn current(start: i64, end: i64, now: i64) -> bool {
    start >= 0 && end <= MAX_UNIX_SECONDS && (start..end).contains(&now)
}

impl MxPolicy<'_> {
    fn matches(self, domain: &str, host: &str, now: i64) -> Result<bool, Error> {
        if !self.domain.eq_ignore_ascii_case(domain)
            || !current(self.valid_from, self.expires_at, now)
            || self
                .expires_at
                .checked_sub(self.valid_from)
                .is_none_or(|age| age > MAX_STS_AGE_SECONDS)
            || !(1..=MAX_MX_PATTERNS).contains(&self.patterns.len())
        {
            return Err(Error::InvalidMtaSts);
        }

        // Validate even entries after a match. A wildcard spans exactly one label.
        let mut matched = false;
        for &pattern in self.patterns {
            if pattern.len() > 253 {
                return Err(Error::InvalidMtaSts);
            }
            let wildcard = pattern.strip_prefix("*.");
            let base = wildcard.unwrap_or(pattern);
            dns_name(base).map_err(|_| Error::InvalidMtaSts)?;
            matched |= if wildcard.is_some() {
                host.split_once('.')
                    .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case(base))
            } else {
                host.eq_ignore_ascii_case(base)
            };
        }
        Ok(matched)
    }
}

impl MtaSts<'_> {
    fn evaluate(
        self,
        required: &mut bool,
        domain: &str,
        host: &str,
        now: i64,
    ) -> Result<Admission, Error> {
        match self {
            Self::LookupFailed => Err(Error::InvalidMtaSts),
            Self::Enforce(mx) => {
                // Only a valid policy for this domain can establish the pin.
                let matched = mx.matches(domain, host, now)?;
                *required = true;
                if matched {
                    Ok(Admission::Allow)
                } else {
                    Err(Error::UnauthorizedMx)
                }
            }
            Self::Testing(_) | Self::None if *required => Err(Error::MtaStsRequired),
            Self::Testing(mx) if !mx.matches(domain, host, now)? => Ok(Admission::ReportMxMismatch),
            Self::Testing(_) | Self::None => Ok(Admission::Allow),
        }
    }
}

pub struct Policy<'a> {
    hostname: &'a str,
    route: Route<'a>,
    floor: CipherSuiteFloor,
    last_now: i64,
}

impl<'a> Policy<'a> {
    /// Bind the exact connector target independently of the peer's claims.
    pub fn new(
        hostname: &'a str,
        route: Route<'a>,
        minimum_version: ProtocolVersion,
    ) -> Result<Self, Error> {
        dns_name(hostname).map_err(|_| Error::InvalidRoute)?;
        if let Route::Smtp {
            recipient_domain, ..
        } = route
        {
            dns_name(recipient_domain).map_err(|_| Error::InvalidRoute)?;
        }
        let floor =
            CipherSuiteFloor::new(minimum_version, Mode::Standard, 0).map_err(Error::Floor)?;
        Ok(Self {
            hostname,
            route,
            floor,
            last_now: 0,
        })
    }

    /// Use nondecreasing UTC Unix seconds. Keep stronger authenticated SMTP
    /// requirements even when another check rejects the current attempt.
    pub fn evaluate(&mut self, attempt: Attempt<'_>, now: i64) -> Result<Admission, Error> {
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Error::InvalidClock);
        }
        self.last_now = now;
        let (handshake, admission) = match (&mut self.route, attempt) {
            (Route::Https, Attempt::Https(tls)) => (tls, Admission::Allow),
            (
                Route::Smtp {
                    recipient_domain,
                    require_mta_sts,
                    dane: mode,
                },
                Attempt::Smtp {
                    starttls,
                    mta_sts,
                    dane,
                },
            ) => {
                if matches!(dane, Dane::Verified | Dane::Mismatch) {
                    *mode = DaneMode::Required;
                }
                let admission =
                    mta_sts.evaluate(require_mta_sts, recipient_domain, self.hostname, now)?;
                match dane {
                    Dane::Indeterminate => return Err(Error::DaneIndeterminate),
                    Dane::Mismatch => return Err(Error::DaneMismatch),
                    Dane::AuthenticatedAbsence if *mode == DaneMode::Required => {
                        return Err(Error::DaneRequired);
                    }
                    Dane::Verified | Dane::AuthenticatedAbsence => {}
                }
                (starttls, admission)
            }
            _ => return Err(Error::TransportMismatch),
        };

        let version = match handshake {
            Handshake::Plaintext | Handshake::StartTlsUnavailable => {
                return Err(Error::TlsRequired)
            }
            Handshake::Failed => return Err(Error::HandshakeFailed),
            Handshake::Downgraded => return Err(Error::Downgraded),
            Handshake::Established {
                version,
                suite,
                peer,
            } => {
                self.floor
                    .check_suite(version, suite)
                    .map_err(Error::Floor)?;
                let peer = peer.ok_or(Error::UnverifiedPeer)?;
                if !peer.hostname.eq_ignore_ascii_case(self.hostname)
                    || !current(peer.valid_from, peer.expires_at, now)
                {
                    return Err(Error::UnverifiedPeer);
                }
                version
            }
        };
        // Only a fully admitted connection can raise the protocol floor.
        self.floor = CipherSuiteFloor::new(version, Mode::Standard, 0).map_err(Error::Floor)?;
        Ok(admission)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        CipherSuite::{
            TLS13_AES_128_GCM_SHA256 as AES13, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 as AES12,
        },
        ProtocolVersion::{TLSv1_1, TLSv1_2, TLSv1_3},
    };

    const HOST: &str = "mx.example.test";
    const DOMAIN: &str = "recipient.test";
    const SMTP: Route<'static> = Route::Smtp {
        recipient_domain: DOMAIN,
        require_mta_sts: false,
        dane: DaneMode::IfPresent,
    };
    const PEER: VerifiedPeer<'static> = VerifiedPeer {
        hostname: "MX.Example.Test",
        valid_from: 10,
        expires_at: 30,
    };
    const MX: MxPolicy<'static> = MxPolicy {
        domain: "Recipient.Test",
        patterns: &["other.example.test", "*.EXAMPLE.TEST"],
        valid_from: 10,
        expires_at: 20,
    };
    const TLS12: Handshake<'static> = Handshake::Established {
        version: TLSv1_2,
        suite: AES12,
        peer: Some(PEER),
    };
    const TLS13: Handshake<'static> = Handshake::Established {
        version: TLSv1_3,
        suite: AES13,
        peer: Some(PEER),
    };

    fn smtp<'a>(starttls: Handshake<'a>, mta_sts: MtaSts<'a>, dane: Dane) -> Attempt<'a> {
        Attempt::Smtp {
            starttls,
            mta_sts,
            dane,
        }
    }

    fn basic(tls: Handshake<'_>) -> Attempt<'_> {
        smtp(tls, MtaSts::None, Dane::AuthenticatedAbsence)
    }

    #[test]
    fn accepts_verified_starttls_and_https_and_pins_the_highest_version() -> Result<(), Error> {
        for (route, older, newer) in [
            (SMTP, basic(TLS12), basic(TLS13)),
            (Route::Https, Attempt::Https(TLS12), Attempt::Https(TLS13)),
        ] {
            let mut policy = Policy::new(HOST, route, TLSv1_2)?;
            assert_eq!(policy.evaluate(older, 10), Ok(Admission::Allow));
            assert_eq!(policy.evaluate(newer, 11), Ok(Admission::Allow));
            assert_eq!(
                policy.evaluate(older, 11),
                Err(Error::Floor(FloorError::ProtocolRejected))
            );
            assert_eq!(policy.evaluate(newer, 12), Ok(Admission::Allow));

            let mut strict = Policy::new(HOST, route, TLSv1_3)?;
            assert_eq!(
                strict.evaluate(older, 10),
                Err(Error::Floor(FloorError::ProtocolRejected))
            );
            assert_eq!(strict.evaluate(newer, 10), Ok(Admission::Allow));
        }
        Ok(())
    }

    #[test]
    fn invalid_routes_versions_and_mismatched_suites_fail_closed() -> Result<(), Error> {
        for name in [
            "",
            " ",
            "mx",
            "a..test",
            "*.example.test",
            "bad_name.test",
            "mx.example.test.",
        ] {
            assert_eq!(
                Policy::new(name, Route::Https, TLSv1_2).err(),
                Some(Error::InvalidRoute)
            );
            let route = Route::Smtp {
                recipient_domain: name,
                require_mta_sts: false,
                dane: DaneMode::IfPresent,
            };
            assert_eq!(
                Policy::new(HOST, route, TLSv1_2).err(),
                Some(Error::InvalidRoute)
            );
        }
        let mut policy = Policy::new(HOST, SMTP, TLSv1_2)?;
        for version in [
            ProtocolVersion::from(0),
            TLSv1_1,
            ProtocolVersion::from(0x0305),
            ProtocolVersion::from(0xffff),
        ] {
            assert_eq!(
                Policy::new(HOST, SMTP, version).err(),
                Some(Error::Floor(FloorError::ProtocolRejected))
            );
            let tls = Handshake::Established {
                version,
                suite: AES13,
                peer: Some(PEER),
            };
            assert_eq!(
                policy.evaluate(basic(tls), 10),
                Err(Error::Floor(FloorError::ProtocolRejected))
            );
        }
        for (version, suite) in [
            (TLSv1_2, AES13),
            (TLSv1_3, AES12),
            (TLSv1_3, CipherSuite::from(0xffff)),
        ] {
            let tls = Handshake::Established {
                version,
                suite,
                peer: Some(PEER),
            };
            assert_eq!(
                policy.evaluate(basic(tls), 10),
                Err(Error::Floor(FloorError::SuiteRejected))
            );
        }
        Ok(())
    }

    #[test]
    fn no_cleartext_failed_upgrade_or_cross_protocol_retry() -> Result<(), Error> {
        let mut mail = Policy::new(HOST, SMTP, TLSv1_2)?;
        let mut web = Policy::new(HOST, Route::Https, TLSv1_2)?;
        for (tls, error) in [
            (Handshake::Plaintext, Error::TlsRequired),
            (Handshake::StartTlsUnavailable, Error::TlsRequired),
            (Handshake::Failed, Error::HandshakeFailed),
            (Handshake::Downgraded, Error::Downgraded),
        ] {
            assert_eq!(mail.evaluate(basic(tls), 10), Err(error));
            assert_eq!(web.evaluate(Attempt::Https(tls), 10), Err(error));
        }
        assert_eq!(
            mail.evaluate(Attempt::Https(TLS13), 10),
            Err(Error::TransportMismatch)
        );
        assert_eq!(
            web.evaluate(basic(TLS13), 10),
            Err(Error::TransportMismatch)
        );
        Ok(())
    }

    #[test]
    fn verified_dane_still_requires_current_pkix_for_this_host() -> Result<(), Error> {
        let mut policy = Policy::new(HOST, SMTP, TLSv1_2)?;
        for peer in [
            None,
            Some(VerifiedPeer {
                hostname: "",
                ..PEER
            }),
            Some(VerifiedPeer {
                hostname: "other.example.test",
                ..PEER
            }),
            Some(VerifiedPeer {
                valid_from: -1,
                ..PEER
            }),
            Some(VerifiedPeer {
                valid_from: 11,
                ..PEER
            }),
            Some(VerifiedPeer {
                expires_at: 10,
                ..PEER
            }),
            Some(VerifiedPeer {
                expires_at: i64::MAX,
                ..PEER
            }),
        ] {
            let tls = Handshake::Established {
                version: TLSv1_3,
                suite: AES13,
                peer,
            };
            assert_eq!(
                policy.evaluate(smtp(tls, MtaSts::Enforce(MX), Dane::Verified), 10),
                Err(Error::UnverifiedPeer)
            );
        }
        // No rejected TLS 1.3 session has raised the floor.
        assert_eq!(
            policy.evaluate(smtp(TLS12, MtaSts::Enforce(MX), Dane::Verified), 10),
            Ok(Admission::Allow)
        );
        Ok(())
    }

    #[test]
    fn testing_reports_only_mx_mismatch_and_never_waives_tls_or_dane() -> Result<(), Error> {
        let mut policy = Policy::new(HOST, SMTP, TLSv1_2)?;
        let testing = MtaSts::Testing(MxPolicy {
            patterns: &["example.test"],
            ..MX
        });
        let absent = Dane::AuthenticatedAbsence;
        assert_eq!(
            policy.evaluate(smtp(TLS12, testing, absent), 10),
            Ok(Admission::ReportMxMismatch)
        );
        assert_eq!(
            policy.evaluate(smtp(TLS12, MtaSts::Testing(MX), absent), 10),
            Ok(Admission::Allow)
        );
        assert_eq!(
            policy.evaluate(smtp(Handshake::Plaintext, testing, absent), 10),
            Err(Error::TlsRequired)
        );
        assert_eq!(
            policy.evaluate(smtp(TLS12, testing, Dane::Indeterminate), 10),
            Err(Error::DaneIndeterminate)
        );
        assert_eq!(
            policy.evaluate(smtp(TLS12, testing, Dane::Mismatch), 10),
            Err(Error::DaneMismatch)
        );
        assert_eq!(
            policy.evaluate(smtp(TLS12, testing, absent), 10),
            Err(Error::DaneRequired)
        );
        Ok(())
    }

    #[test]
    fn enforcement_checks_every_pattern_and_wildcards_span_one_label() -> Result<(), Error> {
        fn check<'a>(patterns: &'a [&'a str]) -> Attempt<'a> {
            smtp(
                TLS13,
                MtaSts::Enforce(MxPolicy { patterns, ..MX }),
                Dane::Verified,
            )
        }
        let mut policy = Policy::new(HOST, SMTP, TLSv1_2)?;
        assert_eq!(
            policy.evaluate(check(&["MX.EXAMPLE.TEST"]), 10),
            Ok(Admission::Allow)
        );
        assert_eq!(
            policy.evaluate(check(MX.patterns), 10),
            Ok(Admission::Allow)
        );
        for pattern in [
            "*.mx.example.test",
            "*.other.test",
            "example.test",
            "other.example.test",
        ] {
            assert_eq!(
                policy.evaluate(check(&[pattern]), 10),
                Err(Error::UnauthorizedMx)
            );
        }
        assert!(!MX.matches(DOMAIN, "a.mx.example.test", 10)?);
        for pattern in [
            "",
            "*",
            "*.*.example.test",
            "mx.*.test",
            "*.test",
            "mx..test",
        ] {
            assert_eq!(
                policy.evaluate(check(&[HOST, pattern]), 10),
                Err(Error::InvalidMtaSts)
            );
        }
        assert_eq!(policy.evaluate(check(&[]), 10), Err(Error::InvalidMtaSts));
        assert_eq!(
            policy.evaluate(check(&[HOST; MAX_MX_PATTERNS]), 10),
            Ok(Admission::Allow)
        );
        assert_eq!(
            policy.evaluate(check(&[HOST; MAX_MX_PATTERNS + 1]), 10),
            Err(Error::InvalidMtaSts)
        );
        Ok(())
    }

    #[test]
    fn stale_malformed_and_unavailable_sts_are_never_mode_none() -> Result<(), Error> {
        let mut policy = Policy::new(HOST, SMTP, TLSv1_2)?;
        for sts in [
            MtaSts::LookupFailed,
            MtaSts::Testing(MxPolicy {
                domain: "other.test",
                ..MX
            }),
            MtaSts::Testing(MxPolicy {
                patterns: &[],
                ..MX
            }),
            MtaSts::Enforce(MxPolicy {
                valid_from: 11,
                ..MX
            }),
            MtaSts::Enforce(MxPolicy {
                expires_at: i64::MAX,
                ..MX
            }),
        ] {
            assert_eq!(
                policy.evaluate(smtp(TLS13, sts, Dane::Verified), 10),
                Err(Error::InvalidMtaSts)
            );
        }
        let attempt = smtp(TLS13, MtaSts::Enforce(MX), Dane::Verified);
        assert_eq!(policy.evaluate(attempt, 19), Ok(Admission::Allow));
        assert_eq!(policy.evaluate(attempt, 20), Err(Error::InvalidMtaSts));
        assert_eq!(policy.evaluate(attempt, 19), Err(Error::InvalidClock));
        Ok(())
    }

    #[test]
    fn only_current_domain_policy_can_pin_enforcement() -> Result<(), Error> {
        let mut policy = Policy::new(HOST, SMTP, TLSv1_2)?;
        let longest = MxPolicy {
            expires_at: MX.valid_from + MAX_STS_AGE_SECONDS,
            ..MX
        };
        let absent = Dane::AuthenticatedAbsence;
        for invalid in [
            MxPolicy {
                domain: "other.test",
                ..MX
            },
            MxPolicy {
                valid_from: i64::MIN,
                ..MX
            },
            MxPolicy {
                expires_at: longest.expires_at + 1,
                ..MX
            },
        ] {
            assert_eq!(
                policy.evaluate(smtp(TLS12, MtaSts::Enforce(invalid), absent), 10),
                Err(Error::InvalidMtaSts)
            );
        }
        assert_eq!(policy.evaluate(basic(TLS12), 10), Ok(Admission::Allow));
        let mismatch = MtaSts::Enforce(MxPolicy {
            patterns: &["other.example.test"],
            ..longest
        });
        assert_eq!(
            policy.evaluate(smtp(TLS12, mismatch, absent), 10),
            Err(Error::UnauthorizedMx)
        );
        assert_eq!(
            policy.evaluate(basic(TLS12), 10),
            Err(Error::MtaStsRequired)
        );
        assert_eq!(
            policy.evaluate(smtp(TLS12, MtaSts::Enforce(longest), absent), 10),
            Ok(Admission::Allow)
        );
        Ok(())
    }

    #[test]
    fn configured_and_learned_requirements_survive_retries_independently() -> Result<(), Error> {
        let strict = Route::Smtp {
            recipient_domain: DOMAIN,
            require_mta_sts: true,
            dane: DaneMode::Required,
        };
        let mut configured = Policy::new(HOST, strict, TLSv1_2)?;
        let mut learned = Policy::new(HOST, SMTP, TLSv1_2)?;
        let enforce = MtaSts::Enforce(MX);
        assert_eq!(
            learned.evaluate(smtp(TLS13, enforce, Dane::Mismatch), 10),
            Err(Error::DaneMismatch)
        );
        for policy in [&mut configured, &mut learned] {
            assert_eq!(
                policy.evaluate(smtp(TLS13, enforce, Dane::AuthenticatedAbsence), 10),
                Err(Error::DaneRequired)
            );
            for sts in [MtaSts::None, MtaSts::Testing(MX)] {
                assert_eq!(
                    policy.evaluate(smtp(TLS13, sts, Dane::Verified), 10),
                    Err(Error::MtaStsRequired)
                );
            }
            assert_eq!(
                policy.evaluate(smtp(TLS13, enforce, Dane::Verified), 10),
                Ok(Admission::Allow)
            );
        }
        Ok(())
    }

    #[test]
    fn replay_is_deterministic_and_cannot_extend_peer_expiry() -> Result<(), Error> {
        let replay = || -> Result<_, Error> {
            let mut policy = Policy::new(HOST, Route::Https, TLSv1_2)?;
            Ok([i64::MIN, -1, 9, 10, 10, 29, 30, 29, i64::MAX]
                .map(|now| policy.evaluate(Attempt::Https(TLS13), now)))
        };
        let decisions = replay()?;
        assert_eq!(decisions, replay()?);
        assert_eq!(
            decisions,
            [
                Err(Error::InvalidClock),
                Err(Error::InvalidClock),
                Err(Error::UnverifiedPeer),
                Ok(Admission::Allow),
                Ok(Admission::Allow),
                Ok(Admission::Allow),
                Err(Error::UnverifiedPeer),
                Err(Error::InvalidClock),
                Err(Error::InvalidClock),
            ]
        );
        Ok(())
    }
}
