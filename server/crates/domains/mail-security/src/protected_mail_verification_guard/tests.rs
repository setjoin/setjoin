use super::*;
use crate::exchange_smime_facade::{tests::leaf, OmeRights};
use mail::{Consent, Delivery, Disposition, ReadRequest, ReceiptPlan, ReceiptPolicy};
use setjoin_contracts::ids::{ActorId, Generation, InvalidId, MailboxId};
use sha2::{Digest as _, Sha256};
use Warning::{
    Certificate as CertWarning, CertificateMismatch, InvalidSignature, Manifest, Protection,
    SignatureRequired, Unauthorized, UnverifiedReceipt, WeakOrUnsupportedAlgorithm,
};

const START: i64 = 1_798_303_878;
const END: i64 = 2_113_663_878;
const NOW: i64 = 1_900_000_000;
const VALID: Status = Status {
    signature: mail::Signature::Valid,
    receipts: ReceiptPlan::AwaitDisplay,
};

struct Fixture {
    snapshot: Snapshot,
    grant: protected::Grant,
    der: Vec<u8>,
    path: [chain::VerifiedCertificate; 1],
}

impl Fixture {
    fn new() -> Result<Self, InvalidId> {
        let binding = protected::Binding {
            scope: protected::Scope {
                tenant_id: 1,
                actor: ActorId::new(2)?,
                mailbox: MailboxId::new(3)?,
                message: MessageId::new(4)?,
                generation: Generation(5),
                input_sha256: Digest([6; 32]),
            },
            plan: protected::Plan {
                method: Encryption::Smime,
                operation: protected::Operation::Decrypt(protected::View::Body),
            },
            credential_revision: Generation(7),
        };
        let snapshot = Snapshot {
            binding,
            scope: mail::Scope {
                tenant_id: 1,
                actor_id: 2,
                mailbox_id: 3,
                message_id: 4,
                generation: 8,
                recipient_id: 9,
            },
            output_sha256: Digest([10; 32]),
        };
        let der = leaf();
        let path = [chain::VerifiedCertificate {
            der_sha256: Sha256::digest(&der).into(),
            ocsp: chain::Ocsp::Good {
                this_update: START - 1,
                next_update: END + 1,
            },
        }];
        Ok(Self {
            snapshot,
            grant: protected::Grant {
                binding,
                status: protected::Status::Current {
                    valid_from: START - 1,
                    expires_at: END + 1,
                },
            },
            der,
            path,
        })
    }

    fn case<'a>(&'a self, chain: &'a [&'a [u8]]) -> (Read<'a>, Evidence<'a>) {
        let snapshot = &self.snapshot;
        let certificate = Certificate {
            snapshot,
            chain,
            verified_path: &self.path,
        };
        let leaf_sha256 = Digest(self.path[0].der_sha256);
        let read = Read {
            policy: Policy {
                message_id: snapshot.binding.scope.message,
                input_sha256: snapshot.binding.scope.input_sha256,
                view: protected::View::Body,
                method: snapshot.binding.plan.method,
                recipient: Some(Identity {
                    address: "recipient@example.test",
                    leaf_sha256,
                }),
                signer: Some(Identity {
                    address: "sender@example.test",
                    leaf_sha256,
                }),
            },
            message: mail::Message {
                scope: snapshot.scope,
                signature: mail::Signature::Valid,
                receipts: mail::Receipts::Recipient(ReadRequest::AwaitingDisplay),
                parts: &[],
                references: &[],
            },
            review: mail::Review {
                scope: snapshot.scope,
                viewer: mail::Viewer::Recipient(ReceiptPolicy::Ask),
                clearance: mail::Clearance::Clean,
                signature_policy: mail::SignaturePolicy::RequireValid,
                reads: &[],
            },
            candidate_sha256: snapshot.output_sha256,
        };
        let evidence = Evidence {
            grant: Some(&self.grant),
            output: Some(snapshot),
            decryption: Some(Decryption {
                certificate,
                transport: Transport::RsaOaepSha256,
                cipher: Cipher::Aes256Gcm,
            }),
            signature: Some(Signature {
                certificate,
                algorithm: Algorithm::RsaPss,
                digest: Hash::Sha256,
            }),
            report: None,
        };
        (read, evidence)
    }

    // Substitute only the sealed principal constructor. Exercise the real Stage A
    // grant and output checks before the signature, attachment and receipt gates.
    fn check(&self, read: &Read<'_>, evidence: &Evidence<'_>, now: i64) -> Result<Status, Warning> {
        let scope = protected::Scope {
            message: read.policy.message_id,
            input_sha256: read.policy.input_sha256,
            ..self.snapshot.binding.scope
        };
        let request = protected::tests::read(scope, Some(read.policy.method), read.policy.view);
        check_read(&request, read, evidence, now)
    }
}

#[test]
fn certificate_and_ocsp_bounds_are_half_open() -> Result<(), InvalidId> {
    let mut f = Fixture::new()?;
    let chain = [f.der.as_slice()];
    let (read, proof) = f.case(&chain);
    for (now, expected) in [
        (START - 1, Err(CertWarning(chain::Denial::NotYetValid))),
        (START, Ok(VALID)),
        (END - 1, Ok(VALID)),
        (END, Err(CertWarning(chain::Denial::Expired))),
    ] {
        assert_eq!(f.check(&read, &proof, now), expected);
    }
    for (ocsp, reason) in [
        (chain::Ocsp::Revoked, chain::Denial::Revoked),
        (chain::Ocsp::Missing, chain::Denial::OcspUnavailable),
        (chain::Ocsp::Unknown, chain::Denial::OcspUnavailable),
        (
            chain::Ocsp::Good {
                this_update: NOW + 1,
                next_update: END,
            },
            chain::Denial::OcspNotCurrent,
        ),
        (
            chain::Ocsp::Good {
                this_update: START,
                next_update: NOW,
            },
            chain::Denial::OcspNotCurrent,
        ),
    ] {
        f.path[0].ocsp = ocsp;
        let (read, proof) = f.case(&chain);
        assert_eq!(f.check(&read, &proof, NOW), Err(CertWarning(reason)));
    }
    Ok(())
}

#[test]
fn protected_read_never_falls_back_to_plaintext_or_another_view() -> Result<(), InvalidId> {
    use protected::Denial as D;
    let f = Fixture::new()?;
    let chain = [f.der.as_slice()];
    let (mut read, mut proof) = f.case(&chain);
    let unverified = Err(Protection(D::UnverifiedOutput));
    for now in [-1, i64::MAX] {
        assert_eq!(f.check(&read, &proof, now), Err(Protection(D::InvalidTime)));
    }
    for (status, reason) in [
        (protected::Status::Revoked, D::Revoked),
        (protected::Status::Missing, D::MissingCredential),
        (
            protected::Status::Current {
                valid_from: START,
                expires_at: NOW,
            },
            D::Expired,
        ),
    ] {
        let grant = protected::Grant { status, ..f.grant };
        let (_, mut changed) = f.case(&chain);
        changed.grant = Some(&grant);
        assert_eq!(f.check(&read, &changed, NOW), Err(Protection(reason)));
    }
    proof.grant = None;
    assert_eq!(
        f.check(&read, &proof, NOW),
        Err(Protection(D::Unauthorized))
    );
    proof.grant = Some(&f.grant);
    proof.output = None;
    assert_eq!(f.check(&read, &proof, NOW), unverified);
    proof.output = Some(&f.snapshot);
    for digest in [Digest([0; 32]), read.policy.input_sha256, Digest([99; 32])] {
        read.candidate_sha256 = digest;
        assert_eq!(f.check(&read, &proof, NOW), unverified);
    }
    read.candidate_sha256 = f.snapshot.output_sha256;
    read.policy.view = protected::View::Preview;
    assert_eq!(
        f.check(&read, &proof, NOW),
        Err(Protection(D::Unauthorized))
    );
    read.policy.view = protected::View::Body;
    read.policy.method = Encryption::Ome(OmeRights::EncryptOnly);
    assert_eq!(
        f.check(&read, &proof, NOW),
        Err(Protection(D::MethodMismatch))
    );
    read.policy.method = Encryption::Plaintext;
    assert_eq!(f.check(&read, &proof, NOW), Err(Protection(D::Plaintext)));
    Ok(())
}

#[test]
fn stale_authority_and_rotated_credentials_invalidate_the_output() -> Result<(), InvalidId> {
    use protected::Denial as D;
    let f = Fixture::new()?;
    let chain = [f.der.as_slice()];
    let mut variants = [f.grant; 6];
    variants[0].binding.scope.tenant_id = 2;
    variants[1].binding.scope.actor = ActorId::new(3)?;
    variants[2].binding.scope.mailbox = MailboxId::new(4)?;
    variants[3].binding.scope.generation = Generation(6);
    variants[4].binding.scope.message = MessageId::new(5)?;
    variants[5].binding.scope.input_sha256 = Digest([7; 32]);
    for foreign in &variants {
        let (read, mut proof) = f.case(&chain);
        proof.grant = Some(foreign);
        assert_eq!(
            f.check(&read, &proof, NOW),
            Err(Protection(D::Unauthorized))
        );
    }
    for (revision, reason) in [(0, D::InvalidScope), (8, D::UnverifiedOutput)] {
        let mut rotated = f.grant;
        rotated.binding.credential_revision = Generation(revision);
        let (read, mut proof) = f.case(&chain);
        proof.grant = Some(&rotated);
        assert_eq!(f.check(&read, &proof, NOW), Err(Protection(reason)));
    }
    Ok(())
}

#[test]
fn ome_rights_do_not_waive_signature_or_allow_plaintext_export() -> Result<(), InvalidId> {
    let mut f = Fixture::new()?;
    f.snapshot.binding.plan.method = Encryption::Ome(OmeRights::DoNotForward);
    f.grant.binding = f.snapshot.binding;
    let chain = [f.der.as_slice()];
    let (mut read, mut proof) = f.case(&chain);
    assert_eq!(f.check(&read, &proof, NOW), Err(CertificateMismatch));
    read.policy.recipient = None;
    proof.decryption = None;
    assert_eq!(f.check(&read, &proof, NOW), Ok(VALID));
    proof.signature = None;
    assert_eq!(f.check(&read, &proof, NOW), Err(InvalidSignature));

    f.snapshot.binding.plan.operation = protected::Operation::Decrypt(protected::View::Export);
    f.grant.binding = f.snapshot.binding;
    let (mut read, mut proof) = f.case(&chain);
    read.policy.view = protected::View::Export;
    read.policy.recipient = None;
    proof.decryption = None;
    assert_eq!(
        f.check(&read, &proof, NOW),
        Err(Protection(protected::Denial::Unauthorized))
    );
    Ok(())
}

#[test]
fn both_certificates_are_bound_to_the_full_snapshot() -> Result<(), InvalidId> {
    let f = Fixture::new()?;
    let chain = [f.der.as_slice()];
    let s = f.snapshot;
    let mut variants = [s; 11];
    variants[0].binding.scope.tenant_id = 42;
    variants[1].binding.scope.actor = ActorId::new(42)?;
    variants[2].binding.scope.mailbox = MailboxId::new(42)?;
    variants[3].binding.scope.message = MessageId::new(42)?;
    variants[4].binding.scope.generation = Generation(6);
    variants[5].binding.scope.input_sha256 = Digest([42; 32]);
    variants[6].binding.credential_revision = Generation(8);
    variants[7].scope.recipient_id = 42;
    variants[8].scope.generation = 9;
    variants[9].output_sha256 = Digest([42; 32]);
    variants[10].binding.plan.operation = protected::Operation::Decrypt(protected::View::Preview);
    for other in &variants {
        let (read, mut proof) = f.case(&chain);
        proof
            .signature
            .as_mut()
            .ok_or(InvalidId)?
            .certificate
            .snapshot = other;
        assert_eq!(f.check(&read, &proof, NOW), Err(CertificateMismatch));
        let (read, mut proof) = f.case(&chain);
        proof
            .decryption
            .as_mut()
            .ok_or(InvalidId)?
            .certificate
            .snapshot = other;
        assert_eq!(f.check(&read, &proof, NOW), Err(CertificateMismatch));
    }
    Ok(())
}

#[test]
fn invalid_or_foreign_manifest_scopes_and_revoked_access_block_release() -> Result<(), InvalidId> {
    let f = Fixture::new()?;
    let chain = [f.der.as_slice()];
    for invalid in [i64::MIN, -1, 0, 42] {
        let mut variants = [f.snapshot; 4];
        variants[0].scope.tenant_id = invalid;
        variants[1].scope.actor_id = invalid;
        variants[2].scope.mailbox_id = invalid;
        variants[3].scope.message_id = invalid;
        for snapshot in &variants {
            let (mut read, mut proof) = f.case(&chain);
            read.message.scope = snapshot.scope;
            read.review.scope = snapshot.scope;
            proof.output = Some(snapshot);
            assert_eq!(f.check(&read, &proof, NOW), Err(Unauthorized));
        }
    }
    let (mut read, proof) = f.case(&chain);
    read.review.scope.generation = 0;
    assert_eq!(f.check(&read, &proof, NOW), Err(Unauthorized));
    read.review.scope = f.snapshot.scope;
    read.message.scope.recipient_id = 0;
    assert_eq!(f.check(&read, &proof, NOW), Err(Unauthorized));
    read.message.scope = f.snapshot.scope;
    read.review.clearance = mail::Clearance::Revoked;
    assert_eq!(
        f.check(&read, &proof, NOW),
        Err(Manifest(mail::Denial::Forbidden))
    );
    Ok(())
}

#[test]
fn attachment_output_must_match_the_verified_part_by_id_and_digest() -> Result<(), InvalidId> {
    let mut f = Fixture::new()?;
    let view = protected::View::Attachment(std::num::NonZeroU32::MIN);
    f.snapshot.binding.plan.operation = protected::Operation::Decrypt(view);
    f.grant.binding = f.snapshot.binding;
    f.snapshot.output_sha256 = Digest(Sha256::digest(b"good").into());
    let chain = [f.der.as_slice()];
    let denied = Err(Protection(protected::Denial::UnverifiedOutput));
    let (mut read, proof) = f.case(&chain);
    read.policy.view = view;
    assert_eq!(f.check(&read, &proof, NOW), denied);

    for (id, decoded, expected) in [
        (2, b"good", denied),
        (1, b"edit", denied),
        (1, b"good", Ok(VALID)),
    ] {
        let parts = [mail::Part {
            id,
            kind: mail::Kind::File {
                filename: "document.txt",
            },
            size: decoded.len(),
            sha256: Sha256::digest(decoded).into(),
            forwarded_from: None,
        }];
        let reads = [mail::Read {
            scope: f.snapshot.scope,
            part_id: id,
            clearance: mail::Clearance::Clean,
            decoded,
        }];
        let (mut read, proof) = f.case(&chain);
        read.policy.view = view;
        read.message.parts = &parts;
        read.review.reads = &reads;
        assert_eq!(f.check(&read, &proof, NOW), expected);
    }
    Ok(())
}

#[test]
fn damaged_signed_part_blocks_release_and_redacts_the_filename() -> Result<(), InvalidId> {
    let f = Fixture::new()?;
    let chain = [f.der.as_slice()];
    let parts = [mail::Part {
        id: 1,
        kind: mail::Kind::File {
            filename: "document.txt",
        },
        size: 4,
        sha256: Sha256::digest(b"good").into(),
        forwarded_from: None,
    }];
    let reads = [mail::Read {
        scope: f.snapshot.scope,
        part_id: 1,
        clearance: mail::Clearance::Clean,
        decoded: b"edit",
    }];
    let (mut read, proof) = f.case(&chain);
    read.message.parts = &parts;
    read.review.reads = &reads;
    let result = f.check(&read, &proof, NOW);
    assert_eq!(result, Err(Manifest(mail::Denial::Damaged)));
    assert_eq!(format!("{result:?}"), "Err(Manifest(Damaged))");
    Ok(())
}

#[test]
fn pins_san_and_verified_path_are_independent_checks() -> Result<(), InvalidId> {
    let f = Fixture::new()?;
    let chain = [f.der.as_slice()];
    let (mut read, mut proof) = f.case(&chain);
    let identity = read.policy.signer.ok_or(InvalidId)?;
    for pin in [Digest([0; 32]), Digest([42; 32])] {
        read.policy.signer = Some(Identity {
            leaf_sha256: pin,
            ..identity
        });
        assert_eq!(f.check(&read, &proof, NOW), Err(CertificateMismatch));
    }
    read.policy.signer = Some(Identity {
        address: "other@example.test",
        ..identity
    });
    assert_eq!(
        f.check(&read, &proof, NOW),
        Err(CertWarning(chain::Denial::MailboxMismatch))
    );
    read.policy.signer = Some(identity);
    let cert = &mut proof.signature.as_mut().ok_or(InvalidId)?.certificate;
    cert.verified_path = &[];
    assert_eq!(f.check(&read, &proof, NOW), Err(CertificateMismatch));

    let mut changed = f.der.clone();
    changed[0] ^= 1;
    let chain = [changed.as_slice()];
    let (read, proof) = f.case(&chain);
    assert_eq!(
        f.check(&read, &proof, NOW),
        Err(CertWarning(chain::Denial::UntrustedPath))
    );
    Ok(())
}

#[test]
fn only_authenticated_encryption_and_strong_matching_signatures_pass() -> Result<(), InvalidId> {
    let f = Fixture::new()?;
    let chain = [f.der.as_slice()];
    let (read, mut proof) = f.case(&chain);
    let decrypt = proof.decryption.ok_or(InvalidId)?;
    let sign = proof.signature.ok_or(InvalidId)?;
    let weak = Err(WeakOrUnsupportedAlgorithm);
    proof.decryption = None;
    assert_eq!(f.check(&read, &proof, NOW), Err(CertificateMismatch));
    proof.decryption = Some(Decryption {
        transport: Transport::Unsupported,
        ..decrypt
    });
    assert_eq!(f.check(&read, &proof, NOW), weak);
    for cipher in [
        Cipher::Rc2,
        Cipher::Des,
        Cipher::TripleDes,
        Cipher::Aes128Cbc,
        Cipher::Aes256Cbc,
        Cipher::Unknown,
    ] {
        proof.decryption = Some(Decryption { cipher, ..decrypt });
        assert_eq!(f.check(&read, &proof, NOW), weak);
    }
    proof.decryption = Some(Decryption {
        cipher: Cipher::Aes128Gcm,
        ..decrypt
    });
    for digest in [Hash::Sha256, Hash::Sha384, Hash::Sha512] {
        proof.signature = Some(Signature { digest, ..sign });
        assert_eq!(f.check(&read, &proof, NOW), Ok(VALID));
    }
    for digest in [Hash::Sha1, Hash::Md5, Hash::Unknown] {
        proof.signature = Some(Signature { digest, ..sign });
        assert_eq!(f.check(&read, &proof, NOW), weak);
    }
    for algorithm in [Algorithm::Unsupported, Algorithm::Ecdsa] {
        proof.signature = Some(Signature { algorithm, ..sign });
        assert_eq!(f.check(&read, &proof, NOW), weak);
    }
    Ok(())
}

#[test]
fn show_status_cannot_erase_a_bad_or_expected_signature() -> Result<(), InvalidId> {
    let f = Fixture::new()?;
    let chain = [f.der.as_slice()];
    let (mut read, mut proof) = f.case(&chain);
    read.review.signature_policy = mail::SignaturePolicy::ShowStatus;
    read.message.signature = mail::Signature::Unsigned;
    assert_eq!(f.check(&read, &proof, NOW), Err(InvalidSignature));
    proof.signature = None;
    assert_eq!(f.check(&read, &proof, NOW), Err(InvalidSignature));
    read.policy.signer = None;
    for verdict in [
        mail::Signature::Untrusted,
        mail::Signature::Invalid,
        mail::Signature::Unverified,
        mail::Signature::Valid,
    ] {
        read.message.signature = verdict;
        assert_eq!(f.check(&read, &proof, NOW), Err(InvalidSignature));
    }
    read.message.signature = mail::Signature::Unsigned;
    assert_eq!(
        f.check(&read, &proof, NOW),
        Ok(Status {
            signature: mail::Signature::Unsigned,
            ..VALID
        })
    );
    read.review.signature_policy = mail::SignaturePolicy::RequireValid;
    assert_eq!(f.check(&read, &proof, NOW), Err(SignatureRequired));
    Ok(())
}

#[test]
fn request_delivery_and_display_each_require_their_own_evidence() -> Result<(), InvalidId> {
    let f = Fixture::new()?;
    let chain = [f.der.as_slice()];
    let (mut read, mut proof) = f.case(&chain);
    read.review.viewer = mail::Viewer::Sender;
    let sender = |delivery, mdn| mail::Receipts::Sender {
        delivery,
        requested: true,
        mdn,
    };
    let status = |delivery, read| {
        Ok(Status {
            receipts: ReceiptPlan::Sender { delivery, read },
            ..VALID
        })
    };
    read.message.receipts = sender(Delivery::Unknown, None);
    assert_eq!(
        f.check(&read, &proof, NOW),
        status(Delivery::Unknown, mail::ReadStatus::Requested)
    );
    let delivered = VerifiedReport {
        snapshot: &f.snapshot,
        delivery: Delivery::Delivered,
        disposition: None,
    };
    read.message.receipts = sender(Delivery::Delivered, None);
    assert_eq!(f.check(&read, &proof, NOW), Err(UnverifiedReceipt));
    proof.report = Some(delivered);
    assert_eq!(
        f.check(&read, &proof, NOW),
        status(Delivery::Delivered, mail::ReadStatus::Requested)
    );

    let mdn = mail::Mdn {
        scope: f.snapshot.scope,
        disposition: Disposition::Displayed,
    };
    read.message.receipts = sender(Delivery::Delivered, Some(mdn));
    assert_eq!(f.check(&read, &proof, NOW), Err(UnverifiedReceipt));
    proof.report = None;
    assert_eq!(f.check(&read, &proof, NOW), Err(UnverifiedReceipt));
    let displayed = VerifiedReport {
        disposition: Some(Disposition::Displayed),
        ..delivered
    };
    let mut other = f.snapshot;
    other.scope.recipient_id += 1;
    for mismatch in [
        VerifiedReport {
            snapshot: &other,
            ..displayed
        },
        VerifiedReport {
            delivery: Delivery::Delayed,
            ..displayed
        },
        VerifiedReport {
            disposition: Some(Disposition::Declined),
            ..displayed
        },
    ] {
        proof.report = Some(mismatch);
        assert_eq!(f.check(&read, &proof, NOW), Err(UnverifiedReceipt));
    }
    proof.report = Some(displayed);
    assert_eq!(
        f.check(&read, &proof, NOW),
        status(
            Delivery::Delivered,
            mail::ReadStatus::Reported(Disposition::Displayed)
        )
    );
    read.message.receipts = sender(
        Delivery::Delivered,
        Some(mail::Mdn {
            scope: other.scope,
            ..mdn
        }),
    );
    assert_eq!(
        f.check(&read, &proof, NOW),
        Err(Manifest(mail::Denial::Forbidden))
    );
    read.message.receipts = mail::Receipts::Sender {
        delivery: Delivery::Delivered,
        requested: false,
        mdn: Some(mdn),
    };
    assert_eq!(
        f.check(&read, &proof, NOW),
        Err(Manifest(mail::Denial::ConflictingReceipt))
    );
    read.message.receipts = sender(Delivery::Failed, Some(mdn));
    proof.report = Some(VerifiedReport {
        delivery: Delivery::Failed,
        ..displayed
    });
    assert_eq!(
        f.check(&read, &proof, NOW),
        Err(Manifest(mail::Denial::ConflictingReceipt))
    );
    Ok(())
}

#[test]
fn recipient_consent_is_private_and_never_authenticates_a_report() -> Result<(), InvalidId> {
    let f = Fixture::new()?;
    let chain = [f.der.as_slice()];
    let (mut read, mut proof) = f.case(&chain);
    for (policy, consent, receipts) in [
        (ReceiptPolicy::Ask, Consent::Undecided, ReceiptPlan::Ask),
        (ReceiptPolicy::Ask, Consent::Granted, ReceiptPlan::Eligible),
        (
            ReceiptPolicy::Never,
            Consent::Granted,
            ReceiptPlan::Suppressed,
        ),
        (
            ReceiptPolicy::Always,
            Consent::Refused,
            ReceiptPlan::Declined,
        ),
    ] {
        read.review.viewer = mail::Viewer::Recipient(policy);
        read.message.receipts = mail::Receipts::Recipient(ReadRequest::Displayed(consent));
        assert_eq!(
            f.check(&read, &proof, NOW),
            Ok(Status { receipts, ..VALID })
        );
    }
    proof.report = Some(VerifiedReport {
        snapshot: &f.snapshot,
        delivery: Delivery::Delivered,
        disposition: Some(Disposition::Displayed),
    });
    assert_eq!(f.check(&read, &proof, NOW), Err(UnverifiedReceipt));
    Ok(())
}
