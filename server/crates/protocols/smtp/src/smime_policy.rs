//! Outbound policy for one envelope recipient and its SMTP hop. Evaluate every
//! recipient, including those sharing a CMS envelope or an SMTP connection.
//! Callers supply verification results. This module performs no crypto or I/O.

#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub require_signature: bool,
    pub require_encryption: bool,
    pub require_tls: bool,
    pub strict_revocation: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteDomain<'a> {
    pub pattern: &'a str,
    pub policy: Policy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revocation {
    Valid,
    Revoked,
    /// Includes a missing, stale or unavailable check.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Digest {
    Sha256,
    Sha384,
    Sha512,
    Sha1,
    Md5,
    Unknown,
}

impl Digest {
    fn allowed(self) -> bool {
        matches!(self, Self::Sha256 | Self::Sha384 | Self::Sha512)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicKey {
    Rsa { bits: u32 },
    P256,
    P384,
    Ed25519,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// The verifier checked trust, identity, validity period and key usage
    /// for this role. Revocation is evaluated separately.
    pub verified: bool,
    pub key: PublicKey,
    pub signature_digest: Digest,
    pub revocation: Revocation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    pub signer: Certificate,
    pub digest: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentCipher {
    Aes128Gcm,
    Aes256Gcm,
    Aes128Cbc,
    Aes256Cbc,
    TripleDes,
    Des,
    Rc2,
    Rc4,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Encryption {
    pub recipient: Certificate,
    pub cipher: ContentCipher,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tls {
    pub peer: Certificate,
    /// IANA cipher suite code negotiated on this connection.
    pub suite: u16,
}

/// Supply the actual TLS session, verified CMS signature and encryption
/// covering this recipient. A STARTTLS offer, a signing request or an
/// available recipient certificate alone supplies no evidence. Reject failed
/// verification upstream instead of treating a failure as an absent layer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    pub signature: Option<Signature>,
    pub encryption: Option<Encryption>,
    pub tls: Option<Tls>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    Tls,
    Signature,
    Encryption,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidDomain,
    InvalidPattern,
    NoMatchingPolicy,
    Missing(Layer),
    Revoked(Layer),
    RevocationUnknown(Layer),
    Unverified(Layer),
    WeakKey(Layer),
    WeakDigest(Layer),
    WeakCipher(Layer),
}

// Accept ASCII DNS names (including IDNA A-labels) with one optional root dot.
fn dns_name(name: &str) -> Option<&str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let valid = name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    valid.then_some(name)
}

/// Exact domain wins, followed by the longest matching `*.suffix` (one or
/// more subdomain labels), then `*`. Equally specific rules combine all
/// requirements. Malformed rules and missing coverage fail closed.
pub fn resolve(domain: &str, rules: &[RemoteDomain<'_>]) -> Result<Policy, Rejection> {
    let domain = dns_name(domain).ok_or(Rejection::InvalidDomain)?;
    let mut best: Option<(usize, Policy)> = None;
    for rule in rules {
        let rank = if rule.pattern == "*" {
            0
        } else if let Some(suffix) = rule.pattern.strip_prefix("*.") {
            let suffix = dns_name(suffix).ok_or(Rejection::InvalidPattern)?;
            let Some((prefix, tail)) =
                domain.split_at_checked(domain.len().saturating_sub(suffix.len()))
            else {
                continue;
            };
            if !prefix.ends_with('.') || !tail.eq_ignore_ascii_case(suffix) {
                continue;
            }
            suffix.len()
        } else {
            let exact = dns_name(rule.pattern).ok_or(Rejection::InvalidPattern)?;
            if !exact.eq_ignore_ascii_case(domain) {
                continue;
            }
            domain.len()
        };
        match &mut best {
            Some((current, _)) if *current > rank => continue,
            Some((current, policy)) if *current == rank => {
                policy.require_signature |= rule.policy.require_signature;
                policy.require_encryption |= rule.policy.require_encryption;
                policy.require_tls |= rule.policy.require_tls;
                policy.strict_revocation |= rule.policy.strict_revocation;
            }
            _ => best = Some((rank, rule.policy)),
        }
    }
    best.map(|(_, policy)| policy)
        .ok_or(Rejection::NoMatchingPolicy)
}

/// Check required layers in TLS, signature, encryption order. Check every
/// present layer even when optional. Revoked takes priority over unknown,
/// then certificate checks precede TLS suite, CMS digest and content cipher.
pub fn evaluate(
    domain: &str,
    rules: &[RemoteDomain<'_>],
    evidence: Evidence,
) -> Result<(), Rejection> {
    let policy = resolve(domain, rules)?;
    let layers = [
        (Layer::Tls, policy.require_tls, evidence.tls.map(|t| t.peer)),
        (
            Layer::Signature,
            policy.require_signature,
            evidence.signature.map(|s| s.signer),
        ),
        (
            Layer::Encryption,
            policy.require_encryption,
            evidence.encryption.map(|e| e.recipient),
        ),
    ];
    for (layer, required, cert) in layers {
        if required && cert.is_none() {
            return Err(Rejection::Missing(layer));
        }
    }
    let certificates = || {
        layers
            .iter()
            .filter_map(|(layer, _, cert)| cert.as_ref().map(|cert| (*layer, cert)))
    };
    for (layer, cert) in certificates() {
        if cert.revocation == Revocation::Revoked {
            return Err(Rejection::Revoked(layer));
        }
    }
    if policy.strict_revocation {
        for (layer, cert) in certificates() {
            if cert.revocation == Revocation::Unknown {
                return Err(Rejection::RevocationUnknown(layer));
            }
        }
    }
    for (layer, cert) in certificates() {
        if !cert.verified {
            return Err(Rejection::Unverified(layer));
        }
        match cert.key {
            PublicKey::Rsa { bits: 2048.. }
            | PublicKey::P256
            | PublicKey::P384
            | PublicKey::Ed25519 => {}
            _ => return Err(Rejection::WeakKey(layer)),
        }
        if !cert.signature_digest.allowed() {
            return Err(Rejection::WeakDigest(layer));
        }
    }
    if let Some(tls) = evidence.tls {
        // Match the setjoin-tls server floor. Allow TLS 1.3 AES-GCM and
        // ChaCha20-Poly1305, plus TLS 1.2 ECDHE-ECDSA/RSA AES-GCM.
        if !matches!(
            tls.suite,
            0x1301..=0x1303 | 0xc02b | 0xc02c | 0xc02f | 0xc030
        ) {
            return Err(Rejection::WeakCipher(Layer::Tls));
        }
    }
    if let Some(signature) = evidence.signature {
        if !signature.digest.allowed() {
            return Err(Rejection::WeakDigest(Layer::Signature));
        }
    }
    if let Some(encryption) = evidence.encryption {
        if !matches!(
            encryption.cipher,
            ContentCipher::Aes128Gcm
                | ContentCipher::Aes256Gcm
                | ContentCipher::Aes128Cbc
                | ContentCipher::Aes256Cbc
        ) {
            return Err(Rejection::WeakCipher(Layer::Encryption));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPTIONAL: Policy = Policy {
        require_signature: false,
        require_encryption: false,
        require_tls: false,
        strict_revocation: false,
    };
    const STRICT: Policy = Policy {
        strict_revocation: true,
        ..OPTIONAL
    };
    const CERT: Certificate = Certificate {
        verified: true,
        key: PublicKey::Rsa { bits: 2048 },
        signature_digest: Digest::Sha256,
        revocation: Revocation::Valid,
    };
    const SIGNED: Signature = Signature {
        signer: CERT,
        digest: Digest::Sha384,
    };
    const ENCRYPTED: Encryption = Encryption {
        recipient: CERT,
        cipher: ContentCipher::Aes256Gcm,
    };
    const TLS: Tls = Tls {
        peer: CERT,
        suite: 0x1302,
    };

    fn rule(pattern: &str, policy: Policy) -> RemoteDomain<'_> {
        RemoteDomain { pattern, policy }
    }

    fn check(policy: Policy, evidence: Evidence) -> Result<(), Rejection> {
        evaluate("example.test", &[rule("*", policy)], evidence)
    }

    #[test]
    fn all_required_and_present_layer_combinations() {
        const SIGN: u8 = 1;
        const ENCRYPT: u8 = 2;
        const BOTH: u8 = SIGN | ENCRYPT;
        const TRANSPORT: u8 = 4;
        for required in 0..8 {
            let policy = Policy {
                require_signature: required & SIGN != 0,
                require_encryption: required & ENCRYPT != 0,
                require_tls: required & TRANSPORT != 0,
                ..STRICT
            };
            for present in 0..8 {
                let evidence = Evidence {
                    signature: (present & SIGN != 0).then_some(SIGNED),
                    encryption: (present & ENCRYPT != 0).then_some(ENCRYPTED),
                    tls: (present & TRANSPORT != 0).then_some(TLS),
                };
                let expected = match required & !present {
                    0 => Ok(()),
                    SIGN | BOTH => Err(Rejection::Missing(Layer::Signature)),
                    ENCRYPT => Err(Rejection::Missing(Layer::Encryption)),
                    _ => Err(Rejection::Missing(Layer::Tls)),
                };
                assert_eq!(
                    check(policy, evidence),
                    expected,
                    "required={required} present={present}"
                );
            }
        }
    }

    #[test]
    fn most_specific_rule_wins_and_ties_keep_all_requirements() {
        let sign = Policy {
            require_signature: true,
            ..OPTIONAL
        };
        let encrypt = Policy {
            require_encryption: true,
            ..OPTIONAL
        };
        let tls = Policy {
            require_tls: true,
            ..STRICT
        };
        let mut rules = [
            rule("*", OPTIONAL),
            rule("*.Example.test.", sign),
            rule("*.dept.example.test", encrypt),
            rule("mail.dept.example.test", sign),
            rule("MAIL.dept.EXAMPLE.test.", tls),
        ];
        for _ in 0..2 {
            for domain in ["example.test", "badexample.test", "example.test.evil"] {
                assert_eq!(resolve(domain, &rules), Ok(OPTIONAL));
            }
            assert_eq!(resolve("dept.EXAMPLE.test", &rules), Ok(sign));
            assert_eq!(resolve("a.b.dept.example.test.", &rules), Ok(encrypt));
            assert_eq!(
                resolve("Mail.dept.example.test", &rules),
                Ok(Policy {
                    require_signature: true,
                    ..tls
                })
            );
            rules.reverse();
        }
    }

    #[test]
    fn malformed_or_uncovered_destinations_never_fall_back_to_plaintext() {
        let fallback = rule("*", OPTIONAL);
        for bad in [
            "",
            ".",
            "a..test",
            "a.test..",
            "-a.test",
            "a-.test",
            "a@b.test",
            "a.test ",
            "é.test",
            &"a".repeat(64),
        ] {
            assert_eq!(resolve(bad, &[fallback]), Err(Rejection::InvalidDomain));
        }
        for pattern in ["*.", "*test", "a.*.test", "*..test"] {
            assert_eq!(
                resolve("a.test", &[fallback, rule(pattern, STRICT)]),
                Err(Rejection::InvalidPattern)
            );
        }
        assert_eq!(
            evaluate(
                "example.test",
                &[rule("*.example.test", STRICT)],
                Evidence::default()
            ),
            Err(Rejection::NoMatchingPolicy)
        );
    }

    fn with_cert(layer: Layer, cert: Certificate) -> Evidence {
        let mut evidence = Evidence::default();
        match layer {
            Layer::Tls => evidence.tls = Some(Tls { peer: cert, ..TLS }),
            Layer::Signature => {
                evidence.signature = Some(Signature {
                    signer: cert,
                    ..SIGNED
                })
            }
            Layer::Encryption => {
                evidence.encryption = Some(Encryption {
                    recipient: cert,
                    ..ENCRYPTED
                })
            }
        }
        evidence
    }

    #[test]
    fn revocation_disposition_applies_to_each_certificate() {
        for layer in [Layer::Tls, Layer::Signature, Layer::Encryption] {
            for (revocation, relaxed, strict) in [
                (Revocation::Valid, Ok(()), Ok(())),
                (
                    Revocation::Revoked,
                    Err(Rejection::Revoked(layer)),
                    Err(Rejection::Revoked(layer)),
                ),
                (
                    Revocation::Unknown,
                    Ok(()),
                    Err(Rejection::RevocationUnknown(layer)),
                ),
            ] {
                let evidence = with_cert(layer, Certificate { revocation, ..CERT });
                assert_eq!(check(OPTIONAL, evidence), relaxed);
                assert_eq!(check(STRICT, evidence), strict);
            }
        }
    }

    #[test]
    fn certificate_checks_are_independent_of_revocation_mode() {
        for layer in [Layer::Tls, Layer::Signature, Layer::Encryption] {
            let check_cert = |cert| check(OPTIONAL, with_cert(layer, cert));
            assert_eq!(
                check_cert(Certificate {
                    verified: false,
                    ..CERT
                }),
                Err(Rejection::Unverified(layer))
            );
            assert_eq!(
                check_cert(Certificate {
                    key: PublicKey::Unknown,
                    ..CERT
                }),
                Err(Rejection::WeakKey(layer))
            );
            for bits in [0, 1024, 2047, 2048, 4096] {
                let result = check_cert(Certificate {
                    key: PublicKey::Rsa { bits },
                    ..CERT
                });
                assert_eq!(
                    result,
                    if bits < 2048 {
                        Err(Rejection::WeakKey(layer))
                    } else {
                        Ok(())
                    }
                );
            }
            for signature_digest in [Digest::Md5, Digest::Sha1, Digest::Unknown] {
                assert_eq!(
                    check_cert(Certificate {
                        signature_digest,
                        ..CERT
                    }),
                    Err(Rejection::WeakDigest(layer))
                );
            }
        }
    }

    #[test]
    fn optional_protections_still_require_strong_algorithms() {
        for digest in [Digest::Sha1, Digest::Md5, Digest::Unknown] {
            let evidence = Evidence {
                signature: Some(Signature { digest, ..SIGNED }),
                ..Evidence::default()
            };
            assert_eq!(
                check(OPTIONAL, evidence),
                Err(Rejection::WeakDigest(Layer::Signature))
            );
        }
        for cipher in [
            ContentCipher::Des,
            ContentCipher::TripleDes,
            ContentCipher::Rc2,
            ContentCipher::Rc4,
            ContentCipher::Unknown,
        ] {
            let evidence = Evidence {
                encryption: Some(Encryption {
                    cipher,
                    ..ENCRYPTED
                }),
                ..Evidence::default()
            };
            assert_eq!(
                check(OPTIONAL, evidence),
                Err(Rejection::WeakCipher(Layer::Encryption))
            );
        }
        for suite in [0x0004, 0x000a, 0x002f, 0xffff] {
            let evidence = Evidence {
                tls: Some(Tls { suite, ..TLS }),
                ..Evidence::default()
            };
            assert_eq!(
                check(OPTIONAL, evidence),
                Err(Rejection::WeakCipher(Layer::Tls))
            );
        }
    }

    #[test]
    fn supported_suites_and_cms_algorithms_pass() {
        for suite in [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02c, 0xc02f, 0xc030] {
            let evidence = Evidence {
                tls: Some(Tls { suite, ..TLS }),
                signature: Some(Signature {
                    digest: Digest::Sha512,
                    ..SIGNED
                }),
                encryption: Some(Encryption {
                    cipher: ContentCipher::Aes256Cbc,
                    ..ENCRYPTED
                }),
            };
            assert_eq!(check(STRICT, evidence), Ok(()));
        }
    }

    #[test]
    fn revoked_recipient_precedes_unknown_peer_and_weak_signature() {
        let evidence = Evidence {
            tls: Some(Tls {
                peer: Certificate {
                    revocation: Revocation::Unknown,
                    ..CERT
                },
                ..TLS
            }),
            signature: Some(Signature {
                digest: Digest::Sha1,
                ..SIGNED
            }),
            encryption: Some(Encryption {
                recipient: Certificate {
                    revocation: Revocation::Revoked,
                    ..CERT
                },
                ..ENCRYPTED
            }),
        };
        assert_eq!(
            check(STRICT, evidence),
            Err(Rejection::Revoked(Layer::Encryption))
        );
        let no_recipient = Evidence {
            encryption: None,
            ..evidence
        };
        assert_eq!(
            check(STRICT, no_recipient),
            Err(Rejection::RevocationUnknown(Layer::Tls))
        );
        assert_eq!(
            check(OPTIONAL, no_recipient),
            Err(Rejection::WeakDigest(Layer::Signature))
        );
    }
}
