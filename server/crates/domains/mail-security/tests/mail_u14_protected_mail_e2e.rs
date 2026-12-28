//! U14 (#1022). The database supplies sealed principals only. Provider evidence
//! is synthetic. Both DSNs must point to the same disposable Setjoin database.

use std::num::NonZeroU32;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use setjoin_authz::{
    policy_runtime::{PolicyRuntime, PolicyRuntimeConfig},
    principals::{MailboxPrincipal, UserPrincipal},
    token::{KeySource, VerifyingKey},
};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, MessageId};
use setjoin_mail_security::{
    attachment_receipt_guard as mail,
    exchange_smime_facade::{
        self as facade, Action, CertificateError, Encryption, EncryptionPolicy, Mailbox, OmeRights,
        Policy, Submission,
    },
    protected_mail_guard::{
        Binding, Denial, Grant, Intent, Operation, Plan, Request, Scope, Status, VerifiedOutput,
        View,
    },
    protected_mail_verification_guard::{self as release, Warning},
    smime_algo_downgrade_guard::{Cipher, Digest as Hash},
    smime_cert_chain_guard as chain,
};
use setjoin_pg::Type;
use tokio::sync::watch;

const START: i64 = 1_900_000_000;
const END: i64 = START + 60;
const OUTPUT: Digest = Digest([42; 32]);
const RECIPIENT: Mailbox<'static> = Mailbox {
    address: "recipient@example.test",
    certificate: None,
};
const REQUIRED: Policy = Policy {
    encryption: EncryptionPolicy::Required,
    require_signature: false,
};

#[test]
fn ome_checks_the_last_address_and_the_entire_envelope_count() {
    let rights = OmeRights::EncryptOnly;
    let check = |recipients: &[Mailbox<'_>]| {
        let submission = Submission {
            action: Action::Send,
            encryption: Encryption::Ome(rights),
            confirmed_rights: Some(rights),
            signer: None,
            recipients,
        };
        facade::evaluate(REQUIRED, &submission, START).decision
    };
    let mut recipients = vec![RECIPIENT; 1_000];
    assert_eq!(check(&[]), Err(facade::Denial::InvalidRecipientCount));
    assert_eq!(check(&recipients[..1]), Ok(()));
    assert_eq!(check(&recipients), Ok(()));
    recipients[999].address = "one@example.test,two@example.test";
    assert_eq!(
        check(&recipients),
        Err(facade::Denial::Recipient(CertificateError::WrongMailbox))
    );
    recipients[999] = RECIPIENT;
    recipients.push(RECIPIENT);
    assert_eq!(
        check(&recipients),
        Err(facade::Denial::InvalidRecipientCount)
    );
}

#[test]
fn smime_limits_leaf_bytes_before_accepting_trust_evidence() {
    let bytes = vec![0; 65_537];
    for (length, reason) in [
        (0, CertificateError::Invalid),
        (65_536, CertificateError::Untrusted),
        (65_537, CertificateError::Invalid),
    ] {
        let recipient = Mailbox {
            certificate: Some(facade::Certificate {
                der: &bytes[..length],
                trusted_leaf_sha256: None,
                revocation: facade::Revocation::Unknown,
            }),
            ..RECIPIENT
        };
        let submission = Submission {
            action: Action::Send,
            encryption: Encryption::Smime,
            confirmed_rights: None,
            signer: None,
            recipients: &[recipient],
        };
        assert_eq!(
            facade::evaluate(REQUIRED, &submission, START).decision,
            Err(facade::Denial::Recipient(reason)),
            "leaf length {length}"
        );
    }
}

struct NoKeys;

impl KeySource for NoKeys {
    async fn key(&self, _kid: &str) -> Option<VerifyingKey> {
        None
    }
}

async fn with_owner(exercise: impl FnOnce(&UserPrincipal, &MailboxPrincipal, Scope)) {
    let config = PolicyRuntimeConfig::new(
        std::env::var("DB_APP_DSN").expect("disposable request database"),
        std::env::var("DB_WORKER_DSN").expect("matching worker connection"),
        "protected.test",
    )
    .with_pool_sizes(2, 1);
    let (_stop, receiver) = watch::channel(false);
    let runtime = PolicyRuntime::build(config, Arc::new(NoKeys), None, receiver)
        .await
        .expect("start policy runtime");
    let rows = runtime
        .admin_pool()
        .run_autocommit_query(
            "WITH tenant AS (
                INSERT INTO domains (name) VALUES ('u14-' || gen_random_uuid() || '.test')
                RETURNING id, name
             ), member AS (
                INSERT INTO users (username, domain_id, email, display_name)
                SELECT 'owner@' || name, id, 'owner@' || name, 'Owner' FROM tenant
                RETURNING id, domain_id, email
             ), candidate AS (
                SELECT member.*, nextval('mailboxes_id_seq') AS mailbox_id FROM member
             ), personal AS (
                INSERT INTO mailboxes (id, user_id, domain_id, email, display_name, is_primary)
                SELECT CASE WHEN mailbox_id = id THEN nextval('mailboxes_id_seq') ELSE mailbox_id END,
                       id, domain_id, email, 'Owner', true FROM candidate
                RETURNING id, user_id
             )
             SELECT tenant.id, tenant.name, member.id, member.email, personal.id
             FROM tenant JOIN member ON member.domain_id = tenant.id
             JOIN personal ON personal.user_id = member.id",
            &[],
        )
        .await
        .expect("create isolated mailbox");
    let [row] = rows.as_slice() else {
        panic!("expected one protected mail owner");
    };
    let tenant_id: i64 = row.get(0);
    let domain: &str = row.get(1);
    let user_id: i64 = row.get(2);
    let email: &str = row.get(3);
    let mailbox_id: i64 = row.get(4);
    let actor = ActorId::new(user_id).expect("owner id");
    let tx = runtime.tx_factory();
    let user = tx.mint_capability_user(actor, email, "").await;
    let mailbox = tx.mint_capability_primary_mailbox(actor, email, "").await;
    let result = catch_unwind(AssertUnwindSafe(|| {
        let user = user.expect("resolve owner");
        let mailbox = mailbox.expect("resolve primary mailbox");
        let scope = Scope {
            tenant_id,
            actor,
            mailbox: MailboxId::new(mailbox_id).expect("mailbox id"),
            generation: user.generation(),
            message: MessageId::new(1022).expect("message id"),
            input_sha256: Digest([17; 32]),
        };
        exercise(&user, &mailbox, scope);
    }));

    // Keep the primary mailbox and owner deletion atomic even on assertion failure.
    let removed = runtime
        .admin_pool()
        .run_autocommit_query(
            "WITH personal AS (
                DELETE FROM mailboxes WHERE id = $1 AND user_id = $2 AND domain_id = $3
                RETURNING user_id
             ), member AS (
                DELETE FROM users WHERE id = $2 AND domain_id = $3
                    AND id IN (SELECT user_id FROM personal) RETURNING domain_id
             )
             DELETE FROM domains WHERE id = $3 AND name = $4
                 AND id IN (SELECT domain_id FROM member) RETURNING id",
            &[
                (&mailbox_id, Type::INT8),
                (&user_id, Type::INT8),
                (&tenant_id, Type::INT8),
                (&domain, Type::TEXT),
            ],
        )
        .await;
    runtime.shutdown().await;
    assert_eq!(removed.expect("remove protected mail fixture").len(), 1);
    if let Err(panic) = result {
        resume_unwind(panic);
    }
}

fn grant(scope: Scope, method: Encryption, operation: Operation) -> Grant {
    Grant {
        binding: Binding {
            scope,
            plan: Plan { method, operation },
            credential_revision: Generation(7),
        },
        status: Status::Current {
            valid_from: START,
            expires_at: END,
        },
    }
}

#[tokio::test]
async fn protected_send_rechecks_exact_rights_and_action_before_delivery() {
    with_owner(|user, mailbox, scope| {
        let rights = OmeRights::DoNotForward;
        let method = Encryption::Ome(rights);
        let submit = |action, encryption, confirmed_rights| {
            let submission = Submission {
                action,
                encryption,
                confirmed_rights,
                signer: None,
                recipients: &[RECIPIENT],
            };
            let intent = Intent::Send {
                selected: Some(method),
                policy: Policy {
                    encryption: EncryptionPolicy::Ome(rights),
                    ..REQUIRED
                },
                submission: &submission,
            };
            let request = Request::new(user, mailbox, scope.message, scope.input_sha256, intent)?;
            let live = grant(scope, method, Operation::Encrypt(action));
            let output = VerifiedOutput {
                binding: live.binding,
                output_sha256: OUTPUT,
            };
            request.verify(Some(&live), START, Some(&output), OUTPUT)
        };
        assert_eq!(submit(Action::Send, method, Some(rights)), Ok(()));
        for confirmation in [None, Some(OmeRights::EncryptOnly)] {
            assert_eq!(
                submit(Action::Send, method, confirmation),
                Err(Denial::Submission(facade::Denial::RightsUnconfirmed))
            );
        }
        assert_eq!(
            submit(Action::Forward, method, Some(rights)),
            Err(Denial::Submission(facade::Denial::ForwardForbidden))
        );
        assert_eq!(
            submit(Action::Send, Encryption::Plaintext, None),
            Err(Denial::MethodMismatch)
        );
    })
    .await;
}

#[tokio::test]
async fn attachment_release_rechecks_time_revision_and_exact_output_after_planning() {
    with_owner(|user, mailbox, scope| {
        const LAST_SECOND: i64 = 253_402_300_799;
        let method = Encryption::Ome(OmeRights::EncryptOnly);
        let view = View::Attachment(NonZeroU32::MAX);
        let intent = Intent::Read {
            detected: Some(method),
            view,
        };
        let request = Request::new(user, mailbox, scope.message, scope.input_sha256, intent)
            .expect("owner attachment request");
        let live = grant(scope, method, Operation::Decrypt(view));
        let proof = VerifiedOutput {
            binding: live.binding,
            output_sha256: OUTPUT,
        };
        assert_eq!(request.plan(Some(&live), START), Ok(live.binding.plan));
        let verify = |grant: &Grant, now| request.verify(Some(grant), now, Some(&proof), OUTPUT);
        for (now, expected) in [
            (-1, Err(Denial::InvalidTime)),
            (START - 1, Err(Denial::NotYetValid)),
            (START, Ok(())),
            (END - 1, Ok(())),
            (END, Err(Denial::Expired)),
            (LAST_SECOND, Err(Denial::Expired)),
            (LAST_SECOND + 1, Err(Denial::InvalidTime)),
        ] {
            assert_eq!(verify(&live, now), expected, "clock {now}");
        }
        for (valid_from, expires_at, expected) in [
            (0, LAST_SECOND, Ok(())),
            (-1, LAST_SECOND, Err(Denial::InvalidTime)),
            (0, LAST_SECOND + 1, Err(Denial::InvalidTime)),
            (START, START, Err(Denial::InvalidTime)),
            (END, START, Err(Denial::InvalidTime)),
        ] {
            let status = Status::Current {
                valid_from,
                expires_at,
            };
            assert_eq!(verify(&Grant { status, ..live }, START), expected);
        }
        for (status, denial) in [
            (Status::Missing, Denial::MissingCredential),
            (Status::Revoked, Denial::Revoked),
            (Status::Unsupported, Denial::Unsupported),
        ] {
            assert_eq!(verify(&Grant { status, ..live }, START), Err(denial));
        }
        let unverified = Err(Denial::UnverifiedOutput);
        let mut rotated = live;
        rotated.binding.credential_revision = Generation(8);
        assert_eq!(request.plan(Some(&rotated), START), Ok(live.binding.plan));
        assert_eq!(verify(&rotated, START), unverified);
        rotated.binding.credential_revision = Generation(0);
        assert_eq!(verify(&rotated, START), Err(Denial::InvalidScope));
        assert_eq!(request.verify(Some(&live), START, None, OUTPUT), unverified);
        for (candidate, reported) in [
            (scope.input_sha256, scope.input_sha256),
            (Digest([0; 32]), Digest([0; 32])),
            (Digest([43; 32]), OUTPUT),
        ] {
            let output = VerifiedOutput {
                output_sha256: reported,
                ..proof
            };
            assert_eq!(
                request.verify(Some(&live), START, Some(&output), candidate),
                unverified
            );
        }
    })
    .await;
}

#[tokio::test]
async fn ome_grants_and_provider_results_are_bound_to_one_message_and_view() {
    with_owner(|user, mailbox, scope| {
        let request = |detected, view| {
            Request::new(
                user,
                mailbox,
                scope.message,
                scope.input_sha256,
                Intent::Read { detected, view },
            )
            .expect("owner read")
        };
        let method = Encryption::Ome(OmeRights::DoNotForward);
        let view = View::Attachment(NonZeroU32::MIN);
        let live = grant(scope, method, Operation::Decrypt(view));
        let read = request(Some(method), view);
        let verify = |grant: &Grant, binding| {
            let output = VerifiedOutput {
                binding,
                output_sha256: OUTPUT,
            };
            read.verify(Some(grant), START, Some(&output), OUTPUT)
        };
        assert_eq!(verify(&live, live.binding), Ok(()));
        assert_eq!(read.plan(None, START), Err(Denial::Unauthorized));
        for (detected, denial) in [
            (None, Denial::Unsupported),
            (Some(Encryption::Plaintext), Denial::Plaintext),
            (Some(Encryption::Smime), Denial::MethodMismatch),
            (
                Some(Encryption::Ome(OmeRights::EncryptOnly)),
                Denial::MethodMismatch,
            ),
        ] {
            assert_eq!(
                request(detected, view).plan(Some(&live), START),
                Err(denial)
            );
        }
        for other in [View::Preview, View::Body, View::Attachment(NonZeroU32::MAX)] {
            let different = grant(scope, method, Operation::Decrypt(other));
            assert_eq!(
                verify(&different, different.binding),
                Err(Denial::Unauthorized)
            );
            assert_eq!(
                verify(&live, different.binding),
                Err(Denial::UnverifiedOutput)
            );
        }
        for other in [
            Scope {
                tenant_id: scope.tenant_id + 1,
                ..scope
            },
            Scope {
                actor: ActorId::new(scope.actor.get() + 1).unwrap(),
                ..scope
            },
            Scope {
                mailbox: MailboxId::new(scope.mailbox.get() + 1).unwrap(),
                ..scope
            },
            Scope {
                generation: Generation(scope.generation.0 + 1),
                ..scope
            },
            Scope {
                message: MessageId::new(1023).unwrap(),
                ..scope
            },
            Scope {
                input_sha256: Digest([18; 32]),
                ..scope
            },
        ] {
            let foreign = grant(other, method, Operation::Decrypt(view));
            assert_eq!(verify(&foreign, foreign.binding), Err(Denial::Unauthorized));
            assert_eq!(
                verify(&live, foreign.binding),
                Err(Denial::UnverifiedOutput)
            );
        }
        for (rights, expected) in [
            (OmeRights::DoNotForward, Err(Denial::Unauthorized)),
            (OmeRights::EncryptOnly, Ok(())),
        ] {
            let method = Encryption::Ome(rights);
            let export = grant(scope, method, Operation::Decrypt(View::Export));
            let output = VerifiedOutput {
                binding: export.binding,
                output_sha256: OUTPUT,
            };
            assert_eq!(
                request(Some(method), View::Export).verify(
                    Some(&export),
                    START,
                    Some(&output),
                    OUTPUT
                ),
                expected
            );
        }
    })
    .await;
}

// The outbound facade's public test certificate covers both mailbox addresses.
fn public_leaf() -> (Vec<u8>, Digest) {
    let der = STANDARD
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
        .expect("public S/MIME test leaf");
    let pin = Digest::from_hex("bc8322c7e80814c7fc97d15a51bffa867ae04b95b98847da04c5c92d7570350e")
        .expect("fixture fingerprint");
    (der, pin)
}

#[test]
fn signed_smime_requires_every_recipient_and_fresh_signer_evidence() {
    let (der, pin) = public_leaf();
    let certificate = facade::Certificate {
        der: &der,
        trusted_leaf_sha256: Some(pin.0),
        revocation: facade::Revocation::Good {
            this_update: START,
            next_update: END,
        },
    };
    let recipient = Mailbox {
        certificate: Some(certificate),
        ..RECIPIENT
    };
    let signer = Mailbox {
        address: "sender@example.test",
        ..recipient
    };
    let policy = Policy {
        encryption: EncryptionPolicy::Smime,
        require_signature: true,
    };
    let recipients = [
        recipient,
        Mailbox {
            address: "second@example.test",
            certificate: None,
        },
    ];
    let mut submission = Submission {
        action: Action::Send,
        encryption: Encryption::Smime,
        confirmed_rights: None,
        signer: None,
        recipients: &recipients[..1],
    };
    let check = |mail: &Submission<'_>, now| facade::evaluate(policy, mail, now).decision;
    assert_eq!(
        check(&submission, START),
        Err(facade::Denial::SignatureRequired)
    );
    submission.signer = Some(signer);
    assert_eq!(check(&submission, END - 1), Ok(()));
    assert_eq!(
        check(&submission, END),
        Err(facade::Denial::Signer(
            CertificateError::RevocationNotCurrent
        ))
    );
    submission.recipients = &recipients;
    assert_eq!(
        check(&submission, START),
        Err(facade::Denial::Recipient(CertificateError::Missing))
    );
    submission.recipients = &recipients[..1];
    submission.encryption = Encryption::Plaintext;
    assert_eq!(
        check(&submission, START),
        Err(facade::Denial::PlaintextDowngrade)
    );
}

#[tokio::test]
async fn signed_smime_read_withholds_receipt_when_evidence_or_manifest_changes() {
    with_owner(|user, mailbox, scope| {
        let live = grant(scope, Encryption::Smime, Operation::Decrypt(View::Body));
        let manifest = mail::Scope {
            tenant_id: scope.tenant_id,
            actor_id: scope.actor.get(),
            mailbox_id: scope.mailbox.get(),
            message_id: scope.message.get(),
            generation: 23,
            recipient_id: 31,
        };
        let snapshot = release::Snapshot {
            binding: live.binding,
            scope: manifest,
            output_sha256: OUTPUT,
        };
        let (der, pin) = public_leaf();
        let certificate = release::Certificate {
            snapshot: &snapshot,
            chain: &[der.as_slice()],
            verified_path: &[chain::VerifiedCertificate {
                der_sha256: pin.0,
                ocsp: chain::Ocsp::Good {
                    this_update: START,
                    next_update: END - 1,
                },
            }],
        };
        let mut read = release::Read {
            policy: release::Policy {
                message_id: scope.message,
                input_sha256: scope.input_sha256,
                view: View::Body,
                method: Encryption::Smime,
                recipient: Some(release::Identity {
                    address: RECIPIENT.address,
                    leaf_sha256: pin,
                }),
                signer: Some(release::Identity {
                    address: "sender@example.test",
                    leaf_sha256: pin,
                }),
            },
            message: mail::Message {
                scope: manifest,
                signature: mail::Signature::Valid,
                receipts: mail::Receipts::Recipient(mail::ReadRequest::Displayed(
                    mail::Consent::Granted,
                )),
                parts: &[],
                references: &[],
            },
            review: mail::Review {
                scope: manifest,
                viewer: mail::Viewer::Recipient(mail::ReceiptPolicy::Ask),
                clearance: mail::Clearance::Clean,
                signature_policy: mail::SignaturePolicy::RequireValid,
                reads: &[],
            },
            candidate_sha256: OUTPUT,
        };
        let decryption = release::Decryption {
            certificate,
            transport: release::Transport::RsaOaepSha256,
            cipher: Cipher::Aes256Gcm,
        };
        let signature = release::Signature {
            certificate,
            algorithm: release::Algorithm::RsaPss,
            digest: Hash::Sha256,
        };
        let mut evidence = release::Evidence {
            grant: Some(&live),
            output: Some(&snapshot),
            decryption: Some(decryption),
            signature: Some(signature),
            report: None,
        };
        let check = |read: &release::Read<'_>, evidence: &release::Evidence<'_>, now| {
            release::verify(user, mailbox, read, evidence, now)
        };
        let eligible = Ok(release::Status {
            signature: mail::Signature::Valid,
            receipts: mail::ReceiptPlan::Eligible,
        });
        assert_eq!(check(&read, &evidence, END - 2), eligible);
        assert_eq!(
            check(&read, &evidence, END - 1),
            Err(Warning::Certificate(chain::Denial::OcspNotCurrent))
        );
        assert_eq!(
            check(&read, &evidence, END),
            Err(Warning::Protection(Denial::Expired))
        );
        let weak = Err(Warning::WeakOrUnsupportedAlgorithm);
        evidence.decryption = Some(release::Decryption {
            cipher: Cipher::Aes256Cbc,
            ..decryption
        });
        assert_eq!(check(&read, &evidence, START), weak);
        evidence.decryption = Some(decryption);
        evidence.signature = Some(release::Signature {
            digest: Hash::Sha1,
            ..signature
        });
        assert_eq!(check(&read, &evidence, START), weak);
        evidence.signature = None;
        assert_eq!(
            check(&read, &evidence, START),
            Err(Warning::InvalidSignature)
        );
        evidence.signature = Some(signature);
        read.review.scope.generation += 1;
        assert_eq!(check(&read, &evidence, START), Err(Warning::Unauthorized));
        read.review.scope = manifest;
        read.review.clearance = mail::Clearance::Blocked;
        assert_eq!(
            check(&read, &evidence, START),
            Err(Warning::Manifest(mail::Denial::Blocked))
        );
        read.review.clearance = mail::Clearance::Clean;
        assert_eq!(check(&read, &evidence, START), eligible);
    })
    .await;
}
