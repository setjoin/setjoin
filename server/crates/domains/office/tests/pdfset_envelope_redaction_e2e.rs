//! PdfSet #1532/#1533. Only principal minting needs the conformance database.
//! The host supplies the signature verdict, live grant and reopened-copy evidence.

use setjoin_authz::{
    pdf_envelope_key::PdfEnvelopeKey,
    principals::{MailboxPrincipal, UserPrincipal},
};
use setjoin_conformance::{
    fixture,
    harness::{request_tx, BoxError, Db},
};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, NodeId, SpaceId, VersionId};
use setjoin_mime::pdf::PdfAdmissionLimits;
use setjoin_office::{
    pdf_envelope_encryption::Scope as DriveScope,
    pdf_sidecar::PdfAuditResponse,
    pdf_wasm_viewport::CopyAudit,
    pdfset_envelope_redaction_guard::{
        Access, Binding, Error, Grant, Scope, Signature, StructuralAudit, Target,
    },
};
use sha2::{Digest as _, Sha256};
use std::fmt::Write as _;

const SIGNED: &[u8] = b"%PDF-1.7\r\n%\xe2\xe3\xcf\xd3\r\n\
    4 0 obj << /Type /Sig /Contents <ba01> >> endobj\r\n%%EOF\r\n\
    5 0 obj << /Type /Sig /Contents <fe02> >> endobj\r\n\
    trailer << /Prev 42 >>\r\n%%EOF\r\n\0\xff";
const SOURCE: &[u8] = b"%PDF-1.7\n2 0 obj (Case-12) endobj\n7 0 obj (Zone-9) endobj\n%%EOF";
const COPY: &[u8] = b"%PDF-1.7\n3 0 obj (Released) endobj\n%%EOF\n";
const TARGETS: &[Target<'static>] = &[
    Target {
        object: 2,
        probe: b"Case-12",
    },
    Target {
        object: 7,
        probe: b"Zone-9",
    },
];
const KEY_ID: &str = "pdf-fixture";
const NOW: u64 = 100;

fn digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

struct Member {
    user: UserPrincipal,
    mailbox: MailboxPrincipal,
    binding: Binding,
}

async fn with_member(case: &str, run: fn(Member)) -> Result<(), BoxError> {
    let Some(db) = Db::for_case(case) else {
        return Ok(());
    };
    let factory = request_tx(db.app_dsn(), 2)?;
    let client = db.connect().await?;
    let account = fixture::account(&client, "pdfset").await?;
    let (user_id, mailbox_id, tenant_id) = (account.user, account.mailbox, account.domain);
    // Keep teardown outside the task so a failed assertion also releases the account.
    let result = tokio::spawn(async move {
        let actor = ActorId::new(user_id).unwrap();
        let user = factory.mint_capability_user(actor, "", "").await?;
        let mailbox = factory
            .mint_capability_primary_mailbox(actor, "", "")
            .await?;
        let binding = Binding {
            actor,
            user_generation: user.generation(),
            mailbox_generation: mailbox.generation(),
            scope: Scope {
                drive: DriveScope {
                    tenant_id,
                    space_id: SpaceId::new(11).unwrap(),
                    object_id: NodeId::new(23).unwrap(),
                    version_id: VersionId::new(31).unwrap(),
                },
                mailbox_id: MailboxId::new(mailbox_id).unwrap(),
                company_id: 17,
            },
        };
        run(Member {
            user,
            mailbox,
            binding,
        });
        Ok::<(), BoxError>(())
    })
    .await;
    fixture::remove(&client, &account).await?;
    result?
}

impl Member {
    fn grant(&self, source: &[u8], signature: Signature) -> Grant {
        Grant {
            binding: self.binding,
            expires_at_secs: NOW + 1,
            source_sha256: digest(source),
            signature,
            can_wrap: true,
            can_create_copy: true,
        }
    }

    fn authorize(&self, scope: Scope, live: Option<Grant>, now: u64) -> Result<Access, Error> {
        Access::authorize(&self.user, &self.mailbox, scope, live, now)
    }

    fn access(&self, grant: Grant) -> Access {
        self.authorize(grant.binding.scope, Some(grant), NOW)
            .unwrap()
    }

    fn key(&self) -> PdfEnvelopeKey {
        let tenant = self.binding.scope.drive.tenant_id;
        let fixture = digest(format!("pdfset-fixture-{tenant}").as_bytes()).0;
        PdfEnvelopeKey::load(tenant, KEY_ID, &fixture, digest(&fixture).0).unwrap()
    }
}

fn audit<'a>(grant: Grant, burned: &'a [Target<'a>], copy: &[u8]) -> StructuralAudit<'a> {
    StructuralAudit {
        binding: grant.binding,
        source_sha256: grant.source_sha256,
        report: CopyAudit {
            copy_sha256: digest(copy),
            true_burn: true,
            audit: PdfAuditResponse {
                faux_redaction_count: 0,
            },
            recoverable_text_count: 0,
        },
        revision_count: 1,
        burned,
        extracted_text: "Released",
        decoded_objects: b"3 0 obj (Released) endobj",
    }
}

#[tokio::test]
async fn signed_round_trip_preserves_every_byte_and_rejects_prefixes() -> Result<(), BoxError> {
    with_member("pdfset.signed", |member| {
        let key = member.key();
        let writer = member.grant(SIGNED, Signature::VerifiedSigned);
        let reader = Grant {
            can_wrap: false,
            ..writer
        };
        let wrap = || {
            member
                .access(writer)
                .wrap_signed_pdf(&key, KEY_ID, SIGNED)
                .unwrap()
        };
        let open = |bytes: &[u8]| member.access(reader).open_signed_pdf(&key, KEY_ID, bytes);
        let frame = wrap();
        let fresh = wrap();
        assert_ne!(frame, fresh);
        for bytes in [&frame, &fresh] {
            assert_eq!(open(bytes).unwrap().as_ref(), SIGNED);
        }
        assert_eq!(
            member.access(reader).wrap_signed_pdf(&key, KEY_ID, SIGNED),
            Err(Error::Denied)
        );
        let short = &SIGNED[..SIGNED.len() - 1];
        assert_eq!(
            member.access(writer).wrap_signed_pdf(&key, KEY_ID, short),
            Err(Error::InvalidEnvelope)
        );
        let stale = member.grant(short, Signature::VerifiedSigned);
        assert_eq!(
            member
                .access(stale)
                .open_signed_pdf(&key, KEY_ID, &frame)
                .err(),
            Some(Error::InvalidEnvelope)
        );
        let incomplete = b"%PDF-1.7\n/Type /Sig";
        let pinned = member.grant(incomplete, Signature::VerifiedSigned);
        assert_eq!(
            member
                .access(pinned)
                .wrap_signed_pdf(&key, KEY_ID, incomplete),
            Err(Error::InvalidEnvelope)
        );
        for end in 0..frame.len() {
            assert_eq!(
                open(&frame[..end]).err(),
                Some(Error::InvalidEnvelope),
                "prefix {end}"
            );
        }
        let mut damaged = frame.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert_eq!(open(&damaged).err(), Some(Error::InvalidEnvelope));
        assert_eq!(
            open(&[frame.as_slice(), &[0]].concat()).err(),
            Some(Error::InvalidEnvelope)
        );
        assert_eq!(open(&frame).unwrap().as_ref(), SIGNED);
    })
    .await
}

#[tokio::test]
async fn grants_frames_and_audits_are_bound_to_their_own_scope() -> Result<(), BoxError> {
    with_member("pdfset.scope", |member| {
        let key = member.key();
        let signed = member.grant(SIGNED, Signature::VerifiedSigned);
        let frame = member
            .access(signed)
            .wrap_signed_pdf(&key, KEY_ID, SIGNED)
            .unwrap();
        let unsigned = member.grant(SOURCE, Signature::Unsigned);
        let scope = member.binding.scope;
        let drive = scope.drive;
        let foreign_tenant = if drive.tenant_id == 1 { 2 } else { 1 };
        // The conformance fixture deliberately allocates distinct user and mailbox IDs.
        let other_mailbox = MailboxId::new(member.user.user().get()).unwrap();
        for requested in [
            Scope {
                drive: DriveScope {
                    tenant_id: foreign_tenant,
                    ..drive
                },
                ..scope
            },
            Scope {
                mailbox_id: other_mailbox,
                ..scope
            },
        ] {
            let mut matching = signed;
            matching.binding.scope = requested;
            assert_eq!(
                member.authorize(requested, Some(matching), NOW).err(),
                Some(Error::Denied)
            );
        }

        let changes: [fn(&mut Scope); 4] = [
            |s| s.company_id += 1,
            |s| s.drive.space_id = SpaceId::new(12).unwrap(),
            |s| s.drive.object_id = NodeId::new(24).unwrap(),
            |s| s.drive.version_id = VersionId::new(32).unwrap(),
        ];
        for change in changes {
            let mut other = signed;
            change(&mut other.binding.scope);
            assert_eq!(
                member.authorize(scope, Some(other), NOW).err(),
                Some(Error::Denied)
            );
            // Even an independently authorized version cannot inherit the frame or burn report.
            assert_eq!(
                member
                    .access(other)
                    .open_signed_pdf(&key, KEY_ID, &frame)
                    .err(),
                Some(Error::InvalidEnvelope)
            );
            let mut evidence = audit(unsigned, TARGETS, COPY);
            change(&mut evidence.binding.scope);
            assert_eq!(
                member.access(unsigned).verify_redacted_copy(
                    SOURCE,
                    TARGETS,
                    COPY,
                    Some(&evidence)
                ),
                Err(Error::Denied)
            );
        }
    })
    .await
}

#[tokio::test]
async fn revocation_and_expiry_take_precedence_over_payload_errors() -> Result<(), BoxError> {
    with_member("pdfset.revocation", |member| {
        let mut key = member.key();
        let grant = member.grant(SIGNED, Signature::VerifiedSigned);
        let authorize = |live, now| member.authorize(member.binding.scope, live, now);
        let frame = authorize(Some(grant), NOW)
            .unwrap()
            .wrap_signed_pdf(&key, KEY_ID, SIGNED)
            .unwrap();
        key.revoke();
        assert_eq!(
            member
                .access(grant)
                .open_signed_pdf(&key, KEY_ID, &frame)
                .err(),
            Some(Error::InvalidEnvelope)
        );
        let open = |live, now| {
            authorize(live, now).and_then(|access| access.open_signed_pdf(&key, KEY_ID, &frame))
        };
        assert_eq!(open(None, NOW).err(), Some(Error::Denied));
        assert_eq!(
            open(Some(grant), grant.expires_at_secs).err(),
            Some(Error::Denied)
        );
        let last = Grant {
            expires_at_secs: u64::MAX,
            ..grant
        };
        assert!(authorize(Some(last), u64::MAX - 1).is_ok());
        assert_eq!(open(Some(last), u64::MAX).err(), Some(Error::Denied));
        let mut stale_user = grant;
        stale_user.binding.user_generation = Generation(u64::MAX);
        let mut stale_mailbox = grant;
        stale_mailbox.binding.mailbox_generation = Generation(u64::MAX);
        for stale in [stale_user, stale_mailbox] {
            assert_eq!(open(Some(stale), NOW).err(), Some(Error::Denied));
        }
        let unsigned = member.grant(SOURCE, Signature::Unsigned);
        assert_eq!(open(Some(unsigned), NOW).err(), Some(Error::Denied));
        assert_eq!(
            member
                .access(unsigned)
                .wrap_signed_pdf(&key, KEY_ID, SOURCE),
            Err(Error::Denied)
        );
        let read_only = Grant {
            can_create_copy: false,
            ..unsigned
        };
        for denied in [grant, read_only] {
            assert_eq!(
                member
                    .access(denied)
                    .verify_redacted_copy(SOURCE, TARGETS, COPY, None),
                Err(Error::Denied)
            );
        }
    })
    .await
}

#[tokio::test]
async fn only_a_complete_rewrite_returns_the_exact_audited_copy() -> Result<(), BoxError> {
    with_member("pdfset.rewrite", |member| {
        let grant = member.grant(SOURCE, Signature::Unsigned);
        let verify = |bytes: &[u8], evidence: Option<&StructuralAudit<'_>>| {
            member
                .access(grant)
                .verify_redacted_copy(SOURCE, TARGETS, bytes, evidence)
                .map(|checked| assert!(std::ptr::eq(checked, bytes)))
        };
        let clean = audit(grant, TARGETS, COPY);
        let rejected = Err(Error::UnverifiedCopy);
        assert_eq!(verify(COPY, Some(&clean)), Ok(()));
        assert_eq!(verify(COPY, None), rejected);
        assert_eq!(verify(&COPY[..COPY.len() - 1], Some(&clean)), rejected);
        let mut partial = audit(grant, &TARGETS[..1], COPY);
        assert_eq!(verify(COPY, Some(&partial)), rejected);
        partial.binding.user_generation = Generation(0);
        assert_eq!(verify(COPY, Some(&partial)), Err(Error::Denied));

        let failures: [fn(&mut StructuralAudit<'_>); 6] = [
            |a| a.report.true_burn = false,
            |a| a.report.audit.faux_redaction_count = 1,
            |a| a.report.recoverable_text_count = u64::MAX,
            |a| a.revision_count = 2,
            |a| a.extracted_text = "Released\nZone-9",
            |a| a.decoded_objects = b"metadata\0\xffZone-9",
        ];
        for change in failures {
            let mut evidence = audit(grant, TARGETS, COPY);
            change(&mut evidence);
            assert_eq!(verify(COPY, Some(&evidence)), rejected);
        }
        let appended = [SOURCE, COPY].concat();
        let leaked = [COPY, b"%Zone-9"].concat();
        for candidate in [
            appended.as_slice(),
            leaked.as_slice(),
            b"%PDF-1.7\ntrailer << /Pr#65v 42 >>\n%%EOF",
            b"%PDF-1.7\n/Type /S#69g\n%%EOF",
        ] {
            // Pin each bad candidate so a digest mismatch cannot explain the rejection.
            assert_eq!(
                verify(candidate, Some(&audit(grant, TARGETS, candidate))),
                rejected
            );
        }
        assert_eq!(verify(COPY, Some(&clean)), Ok(()));
    })
    .await
}

#[tokio::test]
async fn the_last_burn_is_mandatory_and_overlong_plans_are_never_clipped() -> Result<(), BoxError> {
    with_member("pdfset.targets", |member| {
        const LIMIT: usize = 4096;
        let mut source = String::from("%PDF-1.7\n");
        let mut targets = Vec::new();
        for object in 1..=4097 {
            writeln!(source, "{object} 0 obj (X) endobj").unwrap();
            targets.push(Target {
                object,
                probe: b"X",
            });
        }
        source.push_str("%%EOF");
        let source = source.as_bytes();
        let grant = member.grant(source, Signature::Unsigned);
        let verify = |plan: &[Target<'_>], burned: &[Target<'_>]| {
            let evidence = audit(grant, burned, COPY);
            member
                .access(grant)
                .verify_redacted_copy(source, plan, COPY, Some(&evidence))
        };
        let full = &targets[..LIMIT];
        let rejected = Err(Error::UnverifiedCopy);
        assert_eq!(verify(full, full), Ok(COPY));
        assert_eq!(verify(&[], &[]), rejected);
        assert_eq!(verify(full, &full[..LIMIT - 1]), rejected);
        assert_eq!(verify(full, &targets), rejected);
        assert_eq!(verify(&targets, &targets), rejected);
        let mut changed = full.to_vec();
        changed[LIMIT - 1].probe = b"Y";
        assert_eq!(verify(full, &changed), rejected);
        changed[LIMIT - 1] = changed[LIMIT - 2];
        assert_eq!(verify(&changed, &changed), rejected);
        assert_eq!(verify(full, full), Ok(COPY));
    })
    .await
}

#[tokio::test]
async fn probe_and_comparison_limits_fail_closed_at_one_byte_over() -> Result<(), BoxError> {
    with_member("pdfset.scan", |member| {
        // Each decoded window matches the first byte but differs at the last.
        // This exercises the full scan budget with a small, repetitive fixture.
        let mut probe = [b'x'; 4097];
        probe[4095] = b'y';
        let source = [
            b"%PDF-1.7\n1 0 obj (".as_slice(),
            &probe,
            b") endobj\n%%EOF",
        ]
        .concat();
        let grant = member.grant(&source, Signature::Unsigned);
        let verify = |size: usize, text: &str, decoded: &[u8]| {
            let plan = [Target {
                object: 1,
                probe: &probe[..size],
            }];
            let mut evidence = audit(grant, &plan, COPY);
            evidence.extracted_text = text;
            evidence.decoded_objects = decoded;
            member
                .access(grant)
                .verify_redacted_copy(&source, &plan, COPY, Some(&evidence))
        };
        let rejected = Err(Error::UnverifiedCopy);
        assert_eq!(verify(0, "", &[]), rejected);
        assert_eq!(verify(1, "", &[]), Ok(COPY));
        assert_eq!(verify(4097, "", &[]), rejected);

        // After the first width - 1 bytes, each extra byte costs one scan
        // plus a full window comparison. Spaces consume the exact remainder.
        let width = 4096;
        let remaining = 4 * PdfAdmissionLimits::default().max_bytes - COPY.len() - (width - 1);
        let windows = remaining / (width + 1);
        let padding = " ".repeat(remaining % (width + 1));
        let decoded = vec![b'x'; windows + width - 1];
        assert_eq!(verify(width, &padding, &decoded), Ok(COPY));
        assert_eq!(verify(width, &format!("{padding} "), &decoded), rejected);
        assert_eq!(verify(width, &padding, &decoded), Ok(COPY));
    })
    .await
}
