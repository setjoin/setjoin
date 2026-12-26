//! SMTP transport floor for a completed TLS handshake or a pooled connection.
//! Use fresh evidence from the TLS stack before accepting or sending mail.
//! The stack and connector still own chain, identity, revocation, DANE and
//! MTA-STS checks. A rejection never authorizes a plaintext retry.
#![forbid(unsafe_code)]

const TLS12: u16 = 0x0303;
const TLS13: u16 = 0x0304;
// RFC 5280 section 4.1.2.5, 9999-12-31 23:59:59 UTC.
const MAX_X509_TIME: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MinimumVersion {
    Tls12,
    Tls13,
}

/// Select from trusted listener or connector configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub direction: Direction,
    pub minimum_version: MinimumVersion,
}

/// Evidence of a fresh key exchange on this connection. TLS 1.3 suite IDs
/// alone cannot distinguish PSK-only resumption from a fresh key share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyExchange {
    Ecdhe,
    X25519MlKem768,
    /// Includes static RSA, PSK-only and missing key exchange evidence.
    OtherOrUnknown,
}

/// Inclusive UTC Unix seconds from the parsed server leaf certificate.
#[derive(Clone, Copy)]
pub struct Validity {
    pub not_before: i64,
    pub not_after: i64,
}

#[derive(Clone, Copy)]
pub struct TlsSession {
    /// Negotiated IANA version, never the record or ClientHello legacy version.
    pub version: u16,
    /// Negotiated IANA cipher suite ID.
    pub cipher_suite: u16,
    pub key_exchange: KeyExchange,
    /// TLS record compression method. Only the null method (0) is allowed.
    pub compression_method: u8,
    /// Local leaf on inbound SMTP, peer leaf on outbound SMTP. Use None if
    /// absent, malformed or unavailable for this session.
    pub certificate: Option<Validity>,
}

/// Fixed reasons only. No peer names, certificate fields or stack diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidTime,
    TlsRequired,
    UnsupportedVersion,
    BelowMinimum,
    DisallowedCipher,
    DisallowedKeyExchange,
    Compression,
    InvalidCertificate,
    NotYetValid,
    Expired,
}

/// Supply the trusted UTC clock in Unix seconds and None for plaintext,
/// an incomplete handshake or missing negotiation evidence.
pub fn evaluate(
    policy: Policy,
    session: Option<TlsSession>,
    now_unix: i64,
) -> Result<(), Rejection> {
    if !(0..=MAX_X509_TIME).contains(&now_unix) {
        return Err(Rejection::InvalidTime);
    }
    let session = session.ok_or(Rejection::TlsRequired)?;
    let allowed = match session.version {
        TLS12 => {
            if policy.minimum_version == MinimumVersion::Tls13 {
                return Err(Rejection::BelowMinimum);
            }
            // setjoin_tls listeners use ECDHE-ECDSA/RSA with AES-GCM.
            // The outbound downgrade ledger also admits ECDHE ChaCha20-Poly1305.
            matches!(session.cipher_suite, 0xc02b | 0xc02c | 0xc02f | 0xc030)
                || (policy.direction == Direction::Outbound
                    && matches!(session.cipher_suite, 0xcca8 | 0xcca9))
        }
        // AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305.
        TLS13 => matches!(session.cipher_suite, 0x1301..=0x1303),
        _ => return Err(Rejection::UnsupportedVersion),
    };
    if !allowed {
        return Err(Rejection::DisallowedCipher);
    }
    if !matches!(
        (session.version, session.key_exchange),
        (_, KeyExchange::Ecdhe) | (TLS13, KeyExchange::X25519MlKem768)
    ) {
        return Err(Rejection::DisallowedKeyExchange);
    }
    if session.compression_method != 0 {
        return Err(Rejection::Compression);
    }

    let leaf = session.certificate.ok_or(Rejection::InvalidCertificate)?;
    if leaf.not_before < 0 || leaf.not_before >= leaf.not_after || leaf.not_after > MAX_X509_TIME {
        return Err(Rejection::InvalidCertificate);
    }
    if now_unix < leaf.not_before {
        return Err(Rejection::NotYetValid);
    }
    if now_unix > leaf.not_after {
        return Err(Rejection::Expired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const INBOUND: Policy = Policy {
        direction: Direction::Inbound,
        minimum_version: MinimumVersion::Tls12,
    };
    const OUTBOUND: Policy = Policy {
        direction: Direction::Outbound,
        ..INBOUND
    };
    const SESSION: TlsSession = TlsSession {
        version: TLS13,
        cipher_suite: 0x1301,
        key_exchange: KeyExchange::Ecdhe,
        compression_method: 0,
        certificate: Some(Validity {
            not_before: 10,
            not_after: 20,
        }),
    };
    const SESSION_12: TlsSession = TlsSession {
        version: TLS12,
        cipher_suite: 0xc02f,
        ..SESSION
    };

    #[test]
    fn only_the_exact_version_and_direction_specific_suites_pass() {
        // Exhaust the IANA space, including NULL, export, RC4, 3DES, CBC,
        // static RSA with AEAD, cross-version IDs, GREASE and private use.
        const CASES: [(Policy, u16, &[u16]); 4] = [
            (INBOUND, 0x0303, &[0xc02b, 0xc02c, 0xc02f, 0xc030]),
            (
                OUTBOUND,
                0x0303,
                &[0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9],
            ),
            (INBOUND, 0x0304, &[0x1301, 0x1302, 0x1303]),
            (OUTBOUND, 0x0304, &[0x1301, 0x1302, 0x1303]),
        ];
        for (policy, version, expected) in CASES {
            for cipher_suite in 0..=u16::MAX {
                let session = TlsSession {
                    version,
                    cipher_suite,
                    ..SESSION
                };
                let result = if expected.contains(&cipher_suite) {
                    Ok(())
                } else {
                    Err(Rejection::DisallowedCipher)
                };
                assert_eq!(
                    evaluate(policy, Some(session), 15),
                    result,
                    "{policy:?} {version:#06x} {cipher_suite:#06x}"
                );
            }
        }
    }

    #[test]
    fn no_plaintext_legacy_unknown_or_downgraded_sessions() {
        for policy in [INBOUND, OUTBOUND] {
            assert_eq!(evaluate(policy, None, 15), Err(Rejection::TlsRequired));
            for version in (0..=u16::MAX).filter(|v| !matches!(v, 0x0303 | 0x0304)) {
                let session = TlsSession { version, ..SESSION };
                assert_eq!(
                    evaluate(policy, Some(session), 15),
                    Err(Rejection::UnsupportedVersion),
                    "{policy:?} {version:#06x}"
                );
            }
            let strict = Policy {
                minimum_version: MinimumVersion::Tls13,
                ..policy
            };
            assert_eq!(
                evaluate(strict, Some(SESSION_12), 15),
                Err(Rejection::BelowMinimum)
            );
            assert_eq!(evaluate(strict, Some(SESSION), 15), Ok(()));
        }
    }

    #[test]
    fn fresh_key_exchange_and_null_compression_are_independent_requirements() {
        for policy in [INBOUND, OUTBOUND] {
            for session in [SESSION_12, SESSION] {
                let unknown = TlsSession {
                    key_exchange: KeyExchange::OtherOrUnknown,
                    ..session
                };
                assert_eq!(
                    evaluate(policy, Some(unknown), 15),
                    Err(Rejection::DisallowedKeyExchange)
                );
                let hybrid = TlsSession {
                    key_exchange: KeyExchange::X25519MlKem768,
                    ..session
                };
                let expected = if session.version == TLS13 {
                    Ok(())
                } else {
                    Err(Rejection::DisallowedKeyExchange)
                };
                assert_eq!(evaluate(policy, Some(hybrid), 15), expected);
                for compression_method in 1..=u8::MAX {
                    let compressed = TlsSession {
                        compression_method,
                        ..session
                    };
                    assert_eq!(
                        evaluate(policy, Some(compressed), 15),
                        Err(Rejection::Compression)
                    );
                }
            }
        }
    }

    #[test]
    fn certificate_window_is_inclusive_and_rechecked_on_reuse() {
        for policy in [INBOUND, OUTBOUND] {
            for (now, expected) in [
                (i64::MIN, Err(Rejection::InvalidTime)),
                (-1, Err(Rejection::InvalidTime)),
                (9, Err(Rejection::NotYetValid)),
                (10, Ok(())),
                (20, Ok(())),
                (21, Err(Rejection::Expired)),
                (i64::MAX, Err(Rejection::InvalidTime)),
            ] {
                assert_eq!(evaluate(policy, Some(SESSION), now), expected);
            }
            let full_range = TlsSession {
                certificate: Some(Validity {
                    not_before: 0,
                    not_after: MAX_X509_TIME,
                }),
                ..SESSION
            };
            for now in [0, MAX_X509_TIME] {
                assert_eq!(evaluate(policy, Some(full_range), now), Ok(()));
            }
        }
    }

    #[test]
    fn missing_or_malformed_bounds_return_only_a_fixed_reason() {
        for policy in [INBOUND, OUTBOUND] {
            for bounds in [
                None,
                Some((-1, 20)),
                Some((0, -1)),
                Some((15, 15)),
                Some((20, 10)),
                Some((0, MAX_X509_TIME + 1)),
                Some((i64::MIN, i64::MAX)),
            ] {
                let session = TlsSession {
                    certificate: bounds.map(|(not_before, not_after)| Validity {
                        not_before,
                        not_after,
                    }),
                    ..SESSION
                };
                let result = evaluate(policy, Some(session), 15);
                assert_eq!(result, Err(Rejection::InvalidCertificate));
                assert_eq!(format!("{result:?}"), "Err(InvalidCertificate)");
            }
        }
    }
}
