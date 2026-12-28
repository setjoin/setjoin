//! Exchange SE CU1 outbound protection preflight. No delivery, CMS, key access or RMS calls.
//! The adapter supplies trusted policy (including inherited rights and explicit user
//! requirements), the complete resolved envelope, and evidence for this tenant and message.
//! Never take verification results from message headers. Re-evaluate any changed plan,
//! including retries. Failure to apply an approved protection must stop delivery.
#![forbid(unsafe_code)]

use serde::Serialize;
use sha2::{Digest, Sha256};
use x509_parser::{extensions::GeneralName, oid_registry as ids};

/// Matches the SMTP submission envelope limit.
pub const MAX_RECIPIENTS: usize = 1_000;
pub const MAX_LEAF_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum OmeRights {
    #[serde(rename = "Do-Not-Forward")]
    DoNotForward,
    #[serde(rename = "Encrypt-Only")]
    EncryptOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Encryption {
    Plaintext,
    Smime,
    Ome(OmeRights),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncryptionPolicy {
    /// Only this explicit policy permits unsigned or signed plaintext.
    Optional,
    /// Either S/MIME or provider-confirmed OME is sufficient.
    Required,
    Smime,
    Ome(OmeRights),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub encryption: EncryptionPolicy,
    pub require_signature: bool,
}

/// Authenticated OCSP/CRL result for the validated leaf. Times are Unix seconds.
#[derive(Clone, Copy)]
pub enum Revocation {
    Unknown,
    Revoked,
    Good { this_update: i64, next_update: i64 },
}

/// Only a trusted path verifier may supply the SHA-256 of the validated leaf and
/// the corresponding revocation result. It owns chain, signature and strength checks.
#[derive(Clone, Copy)]
pub struct Certificate<'a> {
    pub der: &'a [u8],
    pub trusted_leaf_sha256: Option<[u8; 32]>,
    pub revocation: Revocation,
}

/// A canonical envelope mailbox. Keep a slot even if certificate resolution failed.
#[derive(Clone, Copy)]
pub struct Mailbox<'a> {
    pub address: &'a str,
    pub certificate: Option<Certificate<'a>>,
}

impl Mailbox<'_> {
    // Require one bare address without display names, comments or normalization.
    fn valid_address(&self) -> bool {
        let address = self.address.as_bytes();
        (1..=254).contains(&address.len())
            && address.is_ascii()
            && setjoin_mime::parse_address(address).is_ok_and(|parsed| parsed.address == address)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Action {
    Send,
    Forward,
}

pub struct Submission<'a> {
    pub action: Action,
    pub encryption: Encryption,
    /// Rights the trusted RMS adapter can enforce for the complete envelope.
    pub confirmed_rights: Option<OmeRights>,
    /// Some means signing was requested. Supply the authenticated actor's leaf
    /// only if the matching private key is available, otherwise leave the leaf absent.
    pub signer: Option<Mailbox<'a>>,
    pub recipients: &'a [Mailbox<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum CertificateError {
    Missing,
    Invalid,
    Untrusted,
    NotYetValid,
    Expired,
    WrongMailbox,
    MissingEmailProtection,
    WrongKeyUsage,
    Revoked,
    RevocationUnknown,
    RevocationNotCurrent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Denial {
    InvalidRecipientCount,
    PlaintextDowngrade,
    SmimeRequired,
    RightsMismatch,
    RightsUnconfirmed,
    ForwardForbidden,
    SignatureRequired,
    Signer(CertificateError),
    Recipient(CertificateError),
}

/// Closed vocabulary for both outcomes. No input strings, certificate identifiers,
/// recipient positions or provider diagnostics can be emitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[must_use]
pub struct Receipt {
    pub action: Action,
    pub encryption: Encryption,
    pub signing_requested: bool,
    pub decision: Result<(), Denial>,
}

/// Evaluate the exact proposed submission at a trusted Unix time in seconds.
pub fn evaluate(policy: Policy, submission: &Submission<'_>, now: i64) -> Receipt {
    Receipt {
        action: submission.action,
        encryption: submission.encryption,
        signing_requested: submission.signer.is_some(),
        decision: check(policy, submission, now),
    }
}

fn check(policy: Policy, submission: &Submission<'_>, now: i64) -> Result<(), Denial> {
    if !(1..=MAX_RECIPIENTS).contains(&submission.recipients.len()) {
        return Err(Denial::InvalidRecipientCount);
    }
    check_encryption(policy.encryption, submission)?;
    match submission.signer {
        Some(signer) if !signer.valid_address() => {
            return Err(Denial::Signer(CertificateError::WrongMailbox))
        }
        Some(signer) => check_leaf(signer, Purpose::Sign, now).map_err(Denial::Signer)?,
        None if policy.require_signature => return Err(Denial::SignatureRequired),
        None => {}
    }
    for recipient in submission.recipients {
        if !recipient.valid_address() {
            return Err(Denial::Recipient(CertificateError::WrongMailbox));
        }
        if submission.encryption == Encryption::Smime {
            check_leaf(*recipient, Purpose::Encrypt, now).map_err(Denial::Recipient)?;
        }
    }
    Ok(())
}

fn check_encryption(policy: EncryptionPolicy, submission: &Submission<'_>) -> Result<(), Denial> {
    let encryption = submission.encryption;
    if encryption == Encryption::Plaintext && policy != EncryptionPolicy::Optional {
        return Err(Denial::PlaintextDowngrade);
    }
    match policy {
        EncryptionPolicy::Optional | EncryptionPolicy::Required => {}
        EncryptionPolicy::Smime => {
            if encryption != Encryption::Smime {
                return Err(Denial::SmimeRequired);
            }
        }
        EncryptionPolicy::Ome(required) => {
            if encryption != Encryption::Ome(required) {
                return Err(Denial::RightsMismatch);
            }
        }
    }
    if let Encryption::Ome(rights) = encryption {
        if rights == OmeRights::DoNotForward && submission.action == Action::Forward {
            return Err(Denial::ForwardForbidden);
        }
        if submission.confirmed_rights != Some(rights) {
            return Err(Denial::RightsUnconfirmed);
        }
    } else if submission.confirmed_rights.is_some() {
        return Err(Denial::RightsMismatch);
    }
    Ok(())
}

enum Purpose {
    Sign,
    Encrypt,
}

fn check_leaf(mailbox: Mailbox<'_>, purpose: Purpose, now: i64) -> Result<(), CertificateError> {
    use CertificateError::*;

    let evidence = mailbox.certificate.ok_or(Missing)?;
    if !(1..=MAX_LEAF_BYTES).contains(&evidence.der.len()) {
        return Err(Invalid);
    }
    let digest: [u8; 32] = Sha256::digest(evidence.der).into();
    if Some(digest) != evidence.trusted_leaf_sha256 {
        return Err(Untrusted);
    }
    let cert = crate::certificate::parse(evidence.der).map_err(|_| Invalid)?;
    if cert.is_ca()
        || cert.extensions().iter().any(|extension| {
            let parsed = extension.parsed_extension();
            parsed.error().is_some() || (extension.critical && parsed.unsupported())
        })
    {
        return Err(Invalid);
    }
    if now < cert.validity().not_before.timestamp() {
        return Err(NotYetValid);
    }
    if now > cert.validity().not_after.timestamp() {
        return Err(Expired);
    }
    let address = mailbox.address;
    let san = cert
        .subject_alternative_name()
        .map_err(|_| Invalid)?
        .ok_or(WrongMailbox)?;
    let bound = san.value.general_names.iter().any(|name| {
        matches!(name, GeneralName::RFC822Name(email) if email.eq_ignore_ascii_case(address))
    });
    if !bound {
        return Err(WrongMailbox);
    }
    let eku = cert
        .extended_key_usage()
        .map_err(|_| Invalid)?
        .ok_or(MissingEmailProtection)?;
    if !eku.value.email_protection {
        return Err(MissingEmailProtection);
    }
    let usage = cert
        .key_usage()
        .map_err(|_| Invalid)?
        .ok_or(WrongKeyUsage)?
        .value;
    let algorithm = &cert.public_key().algorithm.algorithm;
    let rsa = *algorithm == ids::OID_PKCS1_RSAENCRYPTION;
    let capable = match purpose {
        Purpose::Sign => {
            usage.digital_signature() && (rsa || *algorithm == ids::OID_KEY_TYPE_EC_PUBLIC_KEY)
        }
        Purpose::Encrypt => usage.key_encipherment() && rsa,
    };
    if !capable || usage.key_cert_sign() {
        return Err(WrongKeyUsage);
    }
    match evidence.revocation {
        Revocation::Good {
            this_update,
            next_update,
        } if this_update <= now && now < next_update => Ok(()),
        Revocation::Good { .. } => Err(RevocationNotCurrent),
        Revocation::Revoked => Err(Revoked),
        Revocation::Unknown => Err(RevocationUnknown),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde_json::json;

    const START: i64 = 1_798_303_878;
    const END: i64 = 2_113_663_878;
    const NOW: i64 = 1_900_000_000;
    const CURRENT: Revocation = Revocation::Good {
        this_update: START,
        next_update: 2_113_663_879,
    };
    const REQUIRED: Policy = Policy {
        encryption: EncryptionPolicy::Required,
        require_signature: false,
    };
    const UNRESOLVED: Mailbox<'static> = Mailbox {
        address: "recipient@example.test",
        certificate: None,
    };

    // Public test leaf only. The path and OCSP verifier are simulated, while
    // DER admission, SAN, EKU, key usage and time checks run against real fields.
    pub(crate) fn leaf() -> Vec<u8> {
        STANDARD
            .decode(concat!(
                "MIIDBjCCAe6gAwIBAgIBATANBgkqhkiG9w0BAQsFADAPMQ0wCwYDVQQDDARUZXN0",
                "MB4XDTI2MTIyNjE2NTExOFoXDTM2MTIyMzE2NTExOFowDzENMAsGA1UEAwwEVGVz",
                "dDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAL/5uG639hT1YnpmcKsL",
                "usOYDBFkFigu1g2wCP7jMHWZzYPW5JE995iE9I13A5ljoZPeNhpOXZXH6df3tUlw",
                "3CRb4i5vEWPbMjVGJCtMd9ptMSncSu2HTWfRcASJbnIe4Z3Dx0ApkGSghxa1NVjJ",
                "sdGtzrxz2N+o3lRrt7RFPe19Z5O5R0n9LJgveJIZU3FOePxCSfD4Yw/oOqBs2ofc",
                "t1h+CU1/qTnIQeDrGrcBMpoZFXT0CCMoTBG0lkYOvnyIMi9LZNKvkMpuCNUJxAev",
                "bCgCNOQsgAMa7XmUCGR1Xg+uyK3GO2bFLSpePS7eAY9czoKfLkepuNUHToUcHEZz",
                "isUCAwEAAaNtMGswDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0l",
                "BAwwCgYIKwYBBQUHAwQwNgYDVR0RBC8wLYETc2VuZGVyQGV4YW1wbGUudGVzdIEW",
                "cmVjaXBpZW50QGV4YW1wbGUudGVzdDANBgkqhkiG9w0BAQsFAAOCAQEAWp/EtOPl",
                "ZefTiU7SmkHydYNXxM22VS8BD0qJTdU6pT0CIuKhcAd7mhfweQy8S7RoMBX5Knte",
                "H1llkJ7K5qWJW52ajI8X4of/4RdNQ/wZik1p9XIVWzdLL6/AdSvf03UtGj+Z7XiL",
                "iobkKFjkeejVqT3yasCVl+9aiOzDy1kg3UsbOd9+qz7IwAra4nfkeiI7+UA8ld2q",
                "zar0G0ZHTOGQ4GgZOszlKs/u+AgS1BHTw/dNVocmrtateEF9XuQ78/N3vU0EvJ/r",
                "0InXp26tbnFNdil4PoAHFdZmXcWiibburAOX0EF+H7ebcD1qJi2S5AyKNsgNtrUU",
                "McjkjFBcFe4Jtw==",
            ))
            .unwrap()
    }

    pub(crate) fn resolved(der: &[u8]) -> Mailbox<'_> {
        Mailbox {
            certificate: Some(Certificate {
                der,
                trusted_leaf_sha256: Some(Sha256::digest(der).into()),
                revocation: CURRENT,
            }),
            ..UNRESOLVED
        }
    }

    fn submission<'a>(recipients: &'a [Mailbox<'a>]) -> Submission<'a> {
        Submission {
            action: Action::Send,
            encryption: Encryption::Smime,
            confirmed_rights: None,
            signer: None,
            recipients,
        }
    }

    #[test]
    fn sign_and_encrypt_requires_both_roles_and_emits_only_fixed_fields() {
        let der = leaf();
        let recipients = [resolved(&der)];
        let mut plan = submission(&recipients);
        let policy = Policy {
            encryption: EncryptionPolicy::Smime,
            require_signature: true,
        };
        assert_eq!(
            evaluate(policy, &plan, NOW).decision,
            Err(Denial::SignatureRequired)
        );
        plan.signer = Some(Mailbox {
            address: "SENDER@example.test",
            ..resolved(&der)
        });
        let accepted = evaluate(policy, &plan, NOW);
        assert_eq!(accepted.decision, Ok(()));
        assert_eq!(
            serde_json::to_value(accepted).unwrap(),
            json!({
                "action":"Send", "encryption":"Smime", "signing_requested":true, "decision":{"Ok":null}
            })
        );
        plan.signer = Some(Mailbox {
            address: "other@example.test",
            ..resolved(&der)
        });
        let denied = evaluate(policy, &plan, NOW);
        assert_eq!(
            serde_json::to_value(denied).unwrap(),
            json!({
                "action":"Send", "encryption":"Smime", "signing_requested":true,
                "decision":{"Err":{"Signer":"WrongMailbox"}}
            })
        );
    }

    #[test]
    fn one_missing_or_untrusted_recipient_blocks_the_entire_envelope() {
        let der = leaf();
        let good = resolved(&der);
        let mut bad = good;
        for digest in [None, Some([0; 32])] {
            bad.certificate.as_mut().unwrap().trusted_leaf_sha256 = digest;
            assert_eq!(
                evaluate(REQUIRED, &submission(&[good, bad]), NOW).decision,
                Err(Denial::Recipient(CertificateError::Untrusted))
            );
        }
        assert_eq!(
            evaluate(REQUIRED, &submission(&[good, UNRESOLVED]), NOW).decision,
            Err(Denial::Recipient(CertificateError::Missing))
        );
    }

    #[test]
    fn validity_is_inclusive_but_next_update_is_exclusive() {
        let der = leaf();
        let recipients = [resolved(&der)];
        let plan = submission(&recipients);
        for (now, expected) in [
            (
                START - 1,
                Err(Denial::Recipient(CertificateError::NotYetValid)),
            ),
            (START, Ok(())),
            (END, Ok(())),
            (END + 1, Err(Denial::Recipient(CertificateError::Expired))),
        ] {
            assert_eq!(evaluate(REQUIRED, &plan, now).decision, expected);
        }
        for (status, reason) in [
            (Revocation::Unknown, CertificateError::RevocationUnknown),
            (Revocation::Revoked, CertificateError::Revoked),
            (
                Revocation::Good {
                    this_update: START,
                    next_update: NOW,
                },
                CertificateError::RevocationNotCurrent,
            ),
            (
                Revocation::Good {
                    this_update: NOW + 1,
                    next_update: END,
                },
                CertificateError::RevocationNotCurrent,
            ),
        ] {
            let mut bad = resolved(&der);
            bad.certificate.as_mut().unwrap().revocation = status;
            let mut signed = submission(&recipients);
            signed.signer = Some(bad);
            assert_eq!(
                evaluate(REQUIRED, &signed, NOW).decision,
                Err(Denial::Signer(reason))
            );
            assert_eq!(
                evaluate(REQUIRED, &submission(&[bad]), NOW).decision,
                Err(Denial::Recipient(reason))
            );
        }
    }

    fn replace_field<const N: usize>(from: [u8; N], to: [u8; N]) -> Vec<u8> {
        let mut der = leaf();
        let offset = der.windows(N).position(|field| field == from).unwrap();
        der[offset..offset + N].copy_from_slice(&to);
        der
    }

    #[test]
    fn explicit_email_eku_and_purpose_specific_key_usage_are_mandatory() {
        // Change emailProtection to serverAuth, then remove the EKU by changing its OID.
        for der in [
            replace_field([5, 5, 7, 3, 4], [5, 5, 7, 3, 1]),
            replace_field([0x55, 0x1d, 37], [0x55, 0x1d, 100]),
        ] {
            assert_eq!(
                evaluate(REQUIRED, &submission(&[resolved(&der)]), NOW).decision,
                Err(Denial::Recipient(CertificateError::MissingEmailProtection))
            );
        }
        let sign_only = replace_field([3, 2, 5, 0xa0], [3, 2, 7, 0x80]);
        let encrypt_only = replace_field([3, 2, 5, 0xa0], [3, 2, 5, 0x20]);
        let recipients = [resolved(&encrypt_only)];
        let mut plan = submission(&recipients);
        plan.signer = Some(resolved(&sign_only));
        assert_eq!(evaluate(REQUIRED, &plan, NOW).decision, Ok(()));
        plan.signer = Some(resolved(&encrypt_only));
        assert_eq!(
            evaluate(REQUIRED, &plan, NOW).decision,
            Err(Denial::Signer(CertificateError::WrongKeyUsage))
        );
        assert_eq!(
            evaluate(REQUIRED, &submission(&[resolved(&sign_only)]), NOW).decision,
            Err(Denial::Recipient(CertificateError::WrongKeyUsage))
        );
    }

    #[test]
    fn signed_plaintext_never_satisfies_an_encryption_requirement() {
        let der = leaf();
        let mut plan = submission(&[UNRESOLVED]);
        plan.encryption = Encryption::Plaintext;
        plan.signer = Some(resolved(&der));
        for encryption in [
            EncryptionPolicy::Required,
            EncryptionPolicy::Smime,
            EncryptionPolicy::Ome(OmeRights::DoNotForward),
            EncryptionPolicy::Ome(OmeRights::EncryptOnly),
        ] {
            let policy = Policy {
                encryption,
                ..REQUIRED
            };
            assert_eq!(
                evaluate(policy, &plan, NOW).decision,
                Err(Denial::PlaintextDowngrade)
            );
        }
        let optional = Policy {
            encryption: EncryptionPolicy::Optional,
            ..REQUIRED
        };
        assert_eq!(evaluate(optional, &plan, NOW).decision, Ok(()));
        plan.signer = Some(UNRESOLVED);
        assert_eq!(
            evaluate(optional, &plan, NOW).decision,
            Err(Denial::Signer(CertificateError::Missing))
        );
    }

    #[test]
    fn ome_needs_exact_confirmed_rights_and_enforces_forwarding_without_recipient_certs() {
        use OmeRights::*;
        for (rights, other, tag) in [
            (DoNotForward, EncryptOnly, "Do-Not-Forward"),
            (EncryptOnly, DoNotForward, "Encrypt-Only"),
        ] {
            let policy = Policy {
                encryption: EncryptionPolicy::Ome(rights),
                ..REQUIRED
            };
            let mut plan = submission(&[UNRESOLVED]);
            assert_eq!(
                evaluate(policy, &plan, NOW).decision,
                Err(Denial::RightsMismatch)
            );
            plan.encryption = Encryption::Ome(rights);
            for confirmation in [None, Some(other)] {
                plan.confirmed_rights = confirmation;
                assert_eq!(
                    evaluate(policy, &plan, NOW).decision,
                    Err(Denial::RightsUnconfirmed)
                );
            }
            plan.confirmed_rights = Some(rights);
            let receipt = evaluate(policy, &plan, NOW);
            assert_eq!(receipt.decision, Ok(()));
            assert_eq!(
                serde_json::to_value(receipt).unwrap()["encryption"]["Ome"],
                tag
            );
            plan.action = Action::Forward;
            let expected = if rights == DoNotForward {
                Err(Denial::ForwardForbidden)
            } else {
                Ok(())
            };
            assert_eq!(evaluate(REQUIRED, &plan, NOW).decision, expected);
            plan.encryption = Encryption::Ome(other);
            plan.confirmed_rights = Some(other);
            assert_eq!(
                evaluate(policy, &plan, NOW).decision,
                Err(Denial::RightsMismatch)
            );
        }
    }

    #[test]
    fn a_confirmed_tag_cannot_replace_smime_or_authorize_an_unprotected_plan() {
        let mut plan = submission(&[UNRESOLVED]);
        let rights = OmeRights::EncryptOnly;
        plan.confirmed_rights = Some(rights);
        plan.encryption = Encryption::Ome(rights);
        let smime = Policy {
            encryption: EncryptionPolicy::Smime,
            ..REQUIRED
        };
        assert_eq!(
            evaluate(smime, &plan, NOW).decision,
            Err(Denial::SmimeRequired)
        );
        let optional = Policy {
            encryption: EncryptionPolicy::Optional,
            ..REQUIRED
        };
        plan.encryption = Encryption::Plaintext;
        assert_eq!(
            evaluate(optional, &plan, NOW).decision,
            Err(Denial::RightsMismatch)
        );
        plan.confirmed_rights = None;
        assert_eq!(evaluate(optional, &plan, NOW).decision, Ok(()));
        plan.encryption = Encryption::Smime;
        assert_eq!(
            evaluate(optional, &plan, NOW).decision,
            Err(Denial::Recipient(CertificateError::Missing))
        );
    }

    #[test]
    fn ome_validates_the_complete_envelope_at_the_limit() {
        let mut recipients = vec![UNRESOLVED; MAX_RECIPIENTS];
        let check_envelope = |recipients: &[Mailbox<'_>]| {
            let mut plan = submission(recipients);
            plan.encryption = Encryption::Ome(OmeRights::EncryptOnly);
            plan.confirmed_rights = Some(OmeRights::EncryptOnly);
            evaluate(REQUIRED, &plan, NOW).decision
        };
        assert_eq!(check_envelope(&recipients), Ok(()));
        for invalid in [
            "missing-domain@",
            "a@example.test,b@example.test",
            "x\r\n@example.test",
        ] {
            recipients.last_mut().unwrap().address = invalid;
            assert_eq!(
                check_envelope(&recipients),
                Err(Denial::Recipient(CertificateError::WrongMailbox))
            );
        }
    }

    #[test]
    fn bounds_and_malformed_inputs_fail_closed() {
        for count in [0, MAX_RECIPIENTS + 1] {
            assert_eq!(
                evaluate(REQUIRED, &submission(&vec![UNRESOLVED; count]), NOW).decision,
                Err(Denial::InvalidRecipientCount)
            );
        }
        let mut trailing = leaf();
        trailing.push(0);
        for der in [vec![], trailing, vec![0; MAX_LEAF_BYTES + 1]] {
            assert_eq!(
                evaluate(REQUIRED, &submission(&[resolved(&der)]), NOW).decision,
                Err(Denial::Recipient(CertificateError::Invalid))
            );
        }
    }
}
