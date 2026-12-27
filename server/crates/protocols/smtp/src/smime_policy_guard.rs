//! Per-recipient S/MIME checks for pristine inbound or final outbound mail.
//! Supply actual CMS results for this recipient and trust domain. Check every
//! signer and recipient before accepting or sending, including on retries.
//! The caller owns parsing, cryptographic verification and trust decisions.
#![forbid(unsafe_code)]

use crate::smime_policy::{
    self, Digest, Layer, PublicKey, Rejection as PolicyError, RemoteDomain, Revocation,
};

pub const MAX_RULES: usize = 1024;
pub const MAX_SIGNER_EMAILS: usize = 64;

/// Only a positively absent layer may be omitted under an optional policy.
#[derive(Clone, Copy)]
pub enum Protection<T> {
    Absent,
    /// Includes malformed, ambiguous, incomplete or unavailable evidence.
    Failed,
    Verified(T),
}

impl<T> Protection<T> {
    fn evidence(self, layer: Layer) -> Result<Option<T>, Rejection> {
        match self {
            Self::Absent => Ok(None),
            Self::Failed => Err(Rejection::Policy(PolicyError::Unverified(layer))),
            Self::Verified(value) => Ok(Some(value)),
        }
    }
}

/// X.509 validity endpoints in Unix seconds, inclusive.
#[derive(Clone, Copy)]
pub struct Validity {
    pub not_before: i64,
    pub not_after: i64,
}

impl Validity {
    fn check(self, now: i64, layer: Layer, revocation: Revocation) -> Result<(), Rejection> {
        // The shared evaluator rejects revoked certificates. For CMS require
        // a fresh positive result even when the hop permits unknown status.
        if revocation != Revocation::Valid {
            return Err(Rejection::Policy(PolicyError::RevocationUnknown(layer)));
        }
        if self.not_before >= self.not_after {
            return Err(Rejection::InvalidValidity(layer));
        }
        if now < self.not_before {
            return Err(Rejection::NotYetValid(layer));
        }
        if now > self.not_after {
            return Err(Rejection::Expired(layer));
        }
        Ok(())
    }
}

/// The CMS verifier must validate the scheme parameters against the reported
/// digest, including the mask generation digest for RSA-PSS.
#[derive(Clone, Copy)]
pub enum SignatureAlgorithm {
    RsaPkcs1v15,
    RsaPss,
    Ecdsa,
    Ed25519,
    Unknown,
}

#[derive(Clone, Copy)]
pub struct Signed<'a> {
    pub cms: smime_policy::Signature,
    pub algorithm: SignatureAlgorithm,
    pub validity: Validity,
    /// Single parsed RFC 5322 From mailbox, never the SMTP reverse path.
    pub from: &'a str,
    /// Mailboxes bound to the same verified signing certificate.
    pub signer_emails: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Encrypted {
    /// Actual content encryption covering this envelope recipient.
    pub cms: smime_policy::Encryption,
    pub validity: Validity,
}

#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    /// Trusted evaluation time, independent of message headers.
    pub now_unix: i64,
    pub signature: Protection<Signed<'a>>,
    pub encryption: Protection<Encrypted>,
    pub tls: Option<smime_policy::Tls>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    Policy(PolicyError),
    TooManyRules,
    InvalidValidity(Layer),
    NotYetValid(Layer),
    Expired(Layer),
    SignatureAlgorithm,
    InvalidFrom,
    InvalidSignerEmails,
    SignerMismatch,
}

// Accept only bare ASCII dot-atoms and DNS labels. Do not strip display
// names, plus tags, whitespace or controls at the identity boundary.
fn mailbox(value: &str) -> bool {
    value.len() <= 254
        && value.split_once('@').is_some_and(|(local, domain)| {
            local.len() <= 64
                && local.split('.').all(|atom| {
                    !atom.is_empty()
                        && atom.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b)
                        })
                })
                && domain.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
                // reqwest's URL parser uses url::Host for HTTPS hosts. The
                // label checks above exclude URL delimiters and escapes.
                && reqwest::Url::parse(&format!("https://{domain}"))
                    .is_ok_and(|url| url.domain().is_some())
        })
}

impl Signed<'_> {
    fn check(self, now: i64) -> Result<(), Rejection> {
        use SignatureAlgorithm::{Ecdsa, Ed25519, RsaPkcs1v15, RsaPss};

        self.validity
            .check(now, Layer::Signature, self.cms.signer.revocation)?;
        if !matches!(
            (self.algorithm, self.cms.signer.key, self.cms.digest),
            (RsaPkcs1v15 | RsaPss, PublicKey::Rsa { .. }, _)
                | (Ecdsa, PublicKey::P256 | PublicKey::P384, _)
                | (Ed25519, PublicKey::Ed25519, Digest::Sha512)
        ) {
            return Err(Rejection::SignatureAlgorithm);
        }
        if !mailbox(self.from) {
            return Err(Rejection::InvalidFrom);
        }
        if !(1..=MAX_SIGNER_EMAILS).contains(&self.signer_emails.len())
            || !self.signer_emails.iter().all(|email| mailbox(email))
        {
            return Err(Rejection::InvalidSignerEmails);
        }
        if !self
            .signer_emails
            .iter()
            .any(|email| email.eq_ignore_ascii_case(self.from))
        {
            return Err(Rejection::SignerMismatch);
        }
        Ok(())
    }
}

/// Apply the recipient domain's signature, encryption and TLS requirements.
/// The shared policy sets the key, digest and content cipher allowlists.
/// CMS also requires the key to support its specific role.
/// Any error blocks delivery, including fallback to signed-only or plaintext.
pub fn evaluate(
    domain: &str,
    rules: &[RemoteDomain<'_>],
    evidence: Evidence<'_>,
) -> Result<(), Rejection> {
    if rules.len() > MAX_RULES {
        return Err(Rejection::TooManyRules);
    }
    let signature = evidence.signature.evidence(Layer::Signature)?;
    let encryption = evidence.encryption.evidence(Layer::Encryption)?;
    smime_policy::evaluate(
        domain,
        rules,
        smime_policy::Evidence {
            signature: signature.map(|s| s.cms),
            encryption: encryption.map(|e| e.cms),
            tls: evidence.tls,
        },
    )
    .map_err(Rejection::Policy)?;
    if let Some(signed) = signature {
        signed.check(evidence.now_unix)?;
    }
    if let Some(encrypted) = encryption {
        if encrypted.cms.recipient.key == PublicKey::Ed25519 {
            return Err(Rejection::Policy(PolicyError::WeakKey(Layer::Encryption)));
        }
        encrypted.validity.check(
            evidence.now_unix,
            Layer::Encryption,
            encrypted.cms.recipient.revocation,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use smime_policy::{Certificate, ContentCipher, Encryption, Policy, Signature, Tls};
    use Protection::{Absent, Failed, Verified};
    use Rejection::Policy as Refused;

    const DOMAIN: &str = "example.test";
    const OPTIONAL: RemoteDomain<'static> = RemoteDomain {
        pattern: "*",
        policy: Policy {
            require_signature: false,
            require_encryption: false,
            require_tls: false,
            strict_revocation: false,
        },
    };
    const CERT: Certificate = Certificate {
        verified: true,
        key: PublicKey::Rsa { bits: 2048 },
        signature_digest: Digest::Sha256,
        revocation: Revocation::Valid,
    };
    const VALIDITY: Validity = Validity {
        not_before: 10,
        not_after: 20,
    };
    const SIGNED: Signed<'static> = Signed {
        cms: Signature {
            signer: CERT,
            digest: Digest::Sha384,
        },
        algorithm: SignatureAlgorithm::RsaPss,
        validity: VALIDITY,
        from: "Alice+Work@example.test",
        signer_emails: &["alias@example.test", "alice+work@EXAMPLE.TEST"],
    };
    const ENCRYPTED: Encrypted = Encrypted {
        cms: Encryption {
            recipient: CERT,
            cipher: ContentCipher::Aes256Gcm,
        },
        validity: VALIDITY,
    };
    const PLAIN: Evidence<'static> = Evidence {
        now_unix: 15,
        signature: Absent,
        encryption: Absent,
        tls: None,
    };

    fn signed(value: Signed<'_>) -> Result<(), Rejection> {
        evaluate(
            DOMAIN,
            &[OPTIONAL],
            Evidence {
                signature: Verified(value),
                ..PLAIN
            },
        )
    }

    fn encrypted(value: Encrypted) -> Result<(), Rejection> {
        evaluate(
            DOMAIN,
            &[OPTIONAL],
            Evidence {
                encryption: Verified(value),
                ..PLAIN
            },
        )
    }

    #[test]
    fn neither_tls_nor_a_signature_satisfies_required_encryption() {
        let mut required = OPTIONAL;
        required.pattern = DOMAIN;
        required.policy.require_encryption = true;
        let rules = [OPTIONAL, required];
        let mut message = PLAIN;
        assert_eq!(evaluate(DOMAIN, &[OPTIONAL], message), Ok(()));
        let missing = Err(Refused(PolicyError::Missing(Layer::Encryption)));
        assert_eq!(evaluate(DOMAIN, &rules, message), missing);
        message.signature = Verified(SIGNED);
        message.tls = Some(Tls {
            peer: CERT,
            suite: 0x1302,
        });
        assert_eq!(evaluate(DOMAIN, &rules, message), missing);
        message.encryption = Verified(ENCRYPTED);
        assert_eq!(evaluate(DOMAIN, &rules, message), Ok(()));
        required.policy.require_signature = true;
        message.signature = Absent;
        assert_eq!(
            evaluate(DOMAIN, &[required], message),
            Err(Refused(PolicyError::Missing(Layer::Signature)))
        );
    }

    #[test]
    fn incomplete_policy_or_failed_verification_never_means_optional() {
        assert_eq!(
            evaluate(DOMAIN, &[], PLAIN),
            Err(Refused(PolicyError::NoMatchingPolicy))
        );
        assert_eq!(
            evaluate(DOMAIN, &[OPTIONAL; MAX_RULES + 1], PLAIN),
            Err(Rejection::TooManyRules)
        );
        for (signature, encryption, layer) in [
            (Failed, Absent, Layer::Signature),
            (Absent, Failed, Layer::Encryption),
        ] {
            let evidence = Evidence {
                signature,
                encryption,
                ..PLAIN
            };
            assert_eq!(
                evaluate(DOMAIN, &[OPTIONAL], evidence),
                Err(Refused(PolicyError::Unverified(layer)))
            );
        }
    }

    #[test]
    fn optional_layers_still_reject_legacy_and_unknown_algorithms() {
        for digest in [Digest::Md5, Digest::Sha1, Digest::Unknown] {
            let mut signature = SIGNED;
            signature.cms.digest = digest;
            assert_eq!(
                signed(signature),
                Err(Refused(PolicyError::WeakDigest(Layer::Signature)))
            );
            let mut encryption = ENCRYPTED;
            encryption.cms.recipient.signature_digest = digest;
            assert_eq!(
                encrypted(encryption),
                Err(Refused(PolicyError::WeakDigest(Layer::Encryption)))
            );
        }
        for cipher in [
            ContentCipher::Des,
            ContentCipher::TripleDes,
            ContentCipher::Rc2,
            ContentCipher::Rc4,
            ContentCipher::Unknown,
        ] {
            let mut encryption = ENCRYPTED;
            encryption.cms.cipher = cipher;
            assert_eq!(
                encrypted(encryption),
                Err(Refused(PolicyError::WeakCipher(Layer::Encryption)))
            );
        }
    }

    #[test]
    fn ed25519_cannot_encrypt_for_a_recipient() {
        let mut encryption = ENCRYPTED;
        encryption.cms.recipient.key = PublicKey::Ed25519;
        assert_eq!(
            encrypted(encryption),
            Err(Refused(PolicyError::WeakKey(Layer::Encryption)))
        );
    }

    #[test]
    fn signature_scheme_must_match_the_key_and_digest() {
        let mut signature = SIGNED;
        signature.algorithm = SignatureAlgorithm::Unknown;
        assert_eq!(signed(signature), Err(Rejection::SignatureAlgorithm));
        signature.algorithm = SignatureAlgorithm::RsaPkcs1v15;
        assert_eq!(signed(signature), Ok(()));
        signature.algorithm = SignatureAlgorithm::Ecdsa;
        assert_eq!(signed(signature), Err(Rejection::SignatureAlgorithm));
        signature.cms.signer.key = PublicKey::P384;
        assert_eq!(signed(signature), Ok(()));
        signature.algorithm = SignatureAlgorithm::Ed25519;
        signature.cms.signer.key = PublicKey::Ed25519;
        assert_eq!(signed(signature), Err(Rejection::SignatureAlgorithm));
        signature.cms.digest = Digest::Sha512;
        assert_eq!(signed(signature), Ok(()));
    }

    #[test]
    fn both_certificates_require_current_validity_and_known_good_status() {
        for layer in [Layer::Signature, Layer::Encryption] {
            let check = |validity, revocation| {
                let cert = Certificate { revocation, ..CERT };
                if layer == Layer::Signature {
                    let mut signature = Signed { validity, ..SIGNED };
                    signature.cms.signer = cert;
                    signed(signature)
                } else {
                    let mut encryption = Encrypted {
                        validity,
                        ..ENCRYPTED
                    };
                    encryption.cms.recipient = cert;
                    encrypted(encryption)
                }
            };
            assert_eq!(
                check(VALIDITY, Revocation::Revoked),
                Err(Refused(PolicyError::Revoked(layer)))
            );
            assert_eq!(
                check(VALIDITY, Revocation::Unknown),
                Err(Refused(PolicyError::RevocationUnknown(layer)))
            );
            for (not_before, not_after, expected) in [
                (10, 14, Err(Rejection::Expired(layer))),
                (10, 15, Ok(())),
                (15, 20, Ok(())),
                (16, 20, Err(Rejection::NotYetValid(layer))),
                (15, 15, Err(Rejection::InvalidValidity(layer))),
                (20, 10, Err(Rejection::InvalidValidity(layer))),
            ] {
                assert_eq!(
                    check(
                        Validity {
                            not_before,
                            not_after
                        },
                        Revocation::Valid
                    ),
                    expected
                );
            }
        }
    }

    #[test]
    fn numeric_hosts_are_invalid_in_both_mailbox_sources() {
        for address in [
            "a@192.0.2.1",
            "a@3221225985",
            "a@0300.0.2.1",
            "a@0x7f.0x1",
            "a@example.123",
        ] {
            assert_eq!(
                signed(Signed {
                    from: address,
                    ..SIGNED
                }),
                Err(Rejection::InvalidFrom)
            );
            assert_eq!(
                signed(Signed {
                    signer_emails: &[SIGNED.from, address],
                    ..SIGNED
                }),
                Err(Rejection::InvalidSignerEmails)
            );
        }
        assert!(mailbox("a@123.example"));
    }

    #[test]
    fn from_must_match_a_complete_certificate_mailbox() {
        assert_eq!(signed(SIGNED), Ok(()));
        for from in [
            "alice@example.test",
            "alice+work@example.test.evil",
            "bob@example.test",
        ] {
            assert_eq!(
                signed(Signed { from, ..SIGNED }),
                Err(Rejection::SignerMismatch)
            );
        }
        for from in [
            "",
            "alice..work@example.test",
            "alice@-example.test",
            "alice@@example.test",
            "Alice <alice@example.test>",
            "a@example.test,b@example.test",
            "a@example.test\r\n",
            "a@ex\u{202e}ample.test",
            &"a".repeat(255),
        ] {
            assert_eq!(
                signed(Signed { from, ..SIGNED }),
                Err(Rejection::InvalidFrom)
            );
        }
        for signer_emails in [
            &[][..],
            &[SIGNED.from, "invalid"][..],
            &[SIGNED.from; MAX_SIGNER_EMAILS + 1][..],
        ] {
            assert_eq!(
                signed(Signed {
                    signer_emails,
                    ..SIGNED
                }),
                Err(Rejection::InvalidSignerEmails)
            );
        }
    }
}
