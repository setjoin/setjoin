//! PdfSet host boundaries. The conformance database mints principals only.
//! Signature verdicts, Drive grants, worker observations and audits are fixtures.

use setjoin_authz::{
    pdf_envelope_key::PdfEnvelopeKey,
    principals::{MailboxPrincipal, UserPrincipal},
};
use setjoin_conformance::{
    fixture,
    harness::{request_tx, BoxError, Db},
};
use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_mime::pdf::{
    inspect_pdf_package, PdfAdmissionLimits, PdfAdmissionOutcome, PdfReadOnlyReason,
};
use setjoin_office::{
    pdf_envelope_encryption::{
        self as envelope, AuthorizedVersion, Denied, EnvelopeSlot, Protection,
    },
    pdf_sidecar::PdfAuditResponse,
    pdf_wasm_viewport::{
        validate_dependencies, ApprovedBuild, CopyAudit, Document, Error, Message, Point, Render,
        Sequence, Tile, Usage, Viewport, ViewportFlag, WorkerFailure, MAX_MEMORY_PAGES,
    },
    pdf_wasm_viewport_host::{HostConfig, PolicyError},
    pdfset_envelope_redaction_guard::{
        self as guard, Access, Binding, Signature, StructuralAudit, Target,
    },
    sidecar_admin_policy::ResolvedDependency,
};
use sha2::{Digest as _, Sha256};

const SIGNED: &[u8] = b"%PDF-1.7\r\n%\xe2\xe3\xcf\xd3\r\n\
    1 0 obj << /Type /Sig /ByteRange [0 73 83 19] /Contents <00aBff12> >> endobj\r\n%%EOF\r\n\
    2 0 obj << /Type /Sig /Contents <fe01> >> endobj\ntrailer << /Prev 42 >>\n%%EOF\r\n\0\xff";
const SIGNED_READ_ONLY: &[u8] = b"%PDF-2.0\n1 0 obj << /Type /Obj#53tm >> endobj\n\
    2 0 obj << /Type /Sig /ByteRange [0 104 110 17] /Contents <bA23> >> endobj\n%%EOF\n";
const READ_ONLY: &[u8] = b"%PDF-2.0\n1 0 obj << /Type /Obj#53tm >> endobj\n%%EOF\n";
const SOURCE: &[u8] = b"%PDF-1.7\n1 0 obj (Case-17) endobj\n%%EOF\n";
const COPY: &[u8] = b"%PDF-1.7\n2 0 obj (Public) endobj\n%%EOF\n";
const TARGETS: &[Target<'static>] = &[Target {
    object: 1,
    probe: b"Case-17",
}];
const KEY_ID: &str = "pdf-fixture";
const HOLD: Protection = Protection {
    delete_protected_version: false,
    legal_hold: true,
    worm: false,
};

fn digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

struct Member {
    user: UserPrincipal,
    mailbox: MailboxPrincipal,
    binding: Binding,
}

async fn with_member(case: &str, check: fn(Member)) -> Result<(), BoxError> {
    let Some(db) = Db::for_case(case) else {
        return Ok(());
    };
    let factory = request_tx(db.app_dsn(), 2)?;
    let client = db.connect().await?;
    let account = fixture::account(&client, "pdf-dpv").await?;
    let (user_id, tenant_id) = (account.user, account.domain);
    // An assertion failure in the task must still release the committed fixture.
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
            scope: guard::Scope {
                drive: envelope::Scope {
                    tenant_id,
                    space_id: SpaceId::new(11).unwrap(),
                    object_id: NodeId::new(13).unwrap(),
                    version_id: VersionId::new(17).unwrap(),
                },
                mailbox_id: mailbox.mailbox(),
                company_id: 19,
            },
        };
        check(Member {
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
    fn key(&self, variant: u8) -> PdfEnvelopeKey {
        let tenant = self.binding.scope.drive.tenant_id;
        let material = digest(format!("fixture-{tenant}-{variant}").as_bytes()).0;
        PdfEnvelopeKey::load(tenant, KEY_ID, &material, digest(&material).0).unwrap()
    }

    fn version(&self, bytes: &[u8]) -> AuthorizedVersion {
        let grant = envelope::Grant {
            actor: self.binding.actor,
            generation: self.binding.user_generation,
            scope: self.binding.scope.drive,
            expires_at_secs: 101,
            signed_payload_sha256: digest(bytes),
            payload_len: bytes.len() as u64,
            protection: Some(HOLD),
            modify_content: true,
            delete: true,
        };
        AuthorizedVersion::authorize(&self.user, grant.scope, Some(grant), 100).unwrap()
    }

    fn access(&self, source: &[u8], signature: Signature) -> Access {
        let grant = guard::Grant {
            binding: self.binding,
            expires_at_secs: 101,
            source_sha256: digest(source),
            signature,
            can_wrap: true,
            can_create_copy: true,
        };
        Access::authorize(
            &self.user,
            &self.mailbox,
            self.binding.scope,
            Some(grant),
            100,
        )
        .unwrap()
    }
}

fn inspect(bytes: &[u8]) -> PdfAdmissionOutcome {
    inspect_pdf_package(bytes, PdfAdmissionLimits::default()).outcome
}

fn build() -> ApprovedBuild {
    let dep = ResolvedDependency {
        name: "pdf-core",
        spdx: "MIT OR Apache-2.0",
        classes: &[],
    };
    validate_dependencies(&["pdf-core"], &[dep]).unwrap()
}

fn document(admission: &PdfAdmissionOutcome) -> Document<'_> {
    Document {
        admission,
        page_count: 1,
        signed: false,
        delete_protected: false,
        legal_hold: false,
        worm: false,
    }
}

const RENDER: Render = Render {
    page: 1,
    zoom: 1.0,
    dpi: 96.0,
};
const EXTENT: Point = Point { x: 612.0, y: 792.0 };
const TILE: Tile = Tile {
    width: 128,
    height: 128,
    sha256: Digest([7; 32]),
};
const USAGE: Usage = Usage {
    peak_pages: 1,
    elapsed_ms: 1,
};

fn ready(doc: Document<'_>) -> (Viewport<'_>, Sequence) {
    let policy = HostConfig::default().validate().unwrap();
    let mut view = policy
        .open(ViewportFlag::WasmQualification, build(), doc)
        .unwrap();
    let token = view.begin(RENDER, EXTENT).unwrap();
    assert_eq!(view.finish(token, USAGE, Ok(TILE)), Ok(TILE));
    assert_eq!(
        view.validate(token, Message::SelectionHitTest(EXTENT), None),
        Ok(())
    );
    (view, token)
}

#[tokio::test]
async fn signed_bytes_survive_storage_and_stay_read_only() -> Result<(), BoxError> {
    with_member("pdf.dpv.signed", |member| {
        let key = member.key(1);
        let version = || member.version(SIGNED);
        let mut slot = EnvelopeSlot::default();
        let stored = slot
            .wrap_signed_pdf(version(), &key, KEY_ID, SIGNED)
            .unwrap()
            .to_vec();
        assert!(!stored.windows(SIGNED.len()).any(|part| part == SIGNED));
        let mut restored = EnvelopeSlot::from_storage(stored);
        assert_eq!(
            restored.wrap_signed_pdf(version(), &key, KEY_ID, SIGNED),
            Err(Denied)
        );
        assert_eq!(restored.delete(version(), &key, KEY_ID), Err(Denied));
        let opened = restored.unwrap_signed_pdf(version(), &key, KEY_ID).unwrap();
        assert_eq!(opened.protection_at_wrap, HOLD);
        let bytes = opened.pdf.as_ref();
        assert_eq!(bytes, SIGNED);
        assert_eq!(digest(bytes), digest(SIGNED));

        let admission = inspect(bytes);
        assert_eq!(admission, PdfAdmissionOutcome::SafeEditable);
        let (view, token) = ready(Document {
            signed: true,
            legal_hold: HOLD.legal_hold,
            ..document(&admission)
        });
        assert_eq!(
            view.validate(token, Message::DeleteVersion, None),
            Err(Error::ProtectedVersion)
        );
        let save = Message::SaveRedactedCopy {
            copy_sha256: digest(COPY),
        };
        assert_eq!(view.validate(token, save, None), Err(Error::SignedBytes));
        assert_eq!(
            member
                .access(SIGNED, Signature::VerifiedSigned)
                .verify_redacted_copy(bytes, TARGETS, COPY, None),
            Err(guard::Error::Denied)
        );
    })
    .await
}

#[tokio::test]
async fn wrong_key_tampering_and_cross_scope_frame_swaps_release_nothing() -> Result<(), BoxError> {
    with_member("pdf.dpv.authentication", |member| {
        let key = member.key(1);
        let wrong = member.key(2);
        let pdf = SIGNED_READ_ONLY;
        let version = || member.version(pdf);
        let access = || member.access(pdf, Signature::VerifiedSigned);
        let mut slot = EnvelopeSlot::default();
        let stored = slot
            .wrap_signed_pdf(version(), &key, KEY_ID, pdf)
            .unwrap()
            .to_vec();
        let scoped = access().wrap_signed_pdf(&key, KEY_ID, pdf).unwrap();
        let open = |data: &[u8], key: &PdfEnvelopeKey| {
            EnvelopeSlot::from_storage(data.to_vec()).unwrap_signed_pdf(version(), key, KEY_ID)
        };
        assert_eq!(open(&stored, &wrong).err(), Some(Denied));
        assert_eq!(
            access().open_signed_pdf(&wrong, KEY_ID, &scoped).err(),
            Some(guard::Error::InvalidEnvelope)
        );

        // Preserve the valid Office v1 prefix when exchanging the two codec frames.
        let (prefix, frame) = stored.split_at(41);
        assert!(frame.starts_with(b"SJPDFENV\x01"));
        assert!(scoped.starts_with(b"SJPDFENV\x01"));
        assert_eq!(open(&[prefix, &scoped].concat(), &key).err(), Some(Denied));
        assert_eq!(
            access().open_signed_pdf(&key, KEY_ID, frame).err(),
            Some(guard::Error::InvalidEnvelope)
        );
        let mut changed = stored.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(open(&changed, &key).err(), Some(Denied));
        assert_eq!(open(&stored[..stored.len() - 1], &key).err(), Some(Denied));
        let mut changed = scoped.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(
            access().open_signed_pdf(&key, KEY_ID, &changed).err(),
            Some(guard::Error::InvalidEnvelope)
        );
        let opened = open(&stored, &key).unwrap();
        let scoped_pdf = access().open_signed_pdf(&key, KEY_ID, &scoped).unwrap();
        let admission = inspect(pdf);
        assert!(matches!(admission, PdfAdmissionOutcome::ReadOnly(_)));
        for bytes in [opened.pdf.as_ref(), scoped_pdf.as_ref()] {
            assert_eq!(bytes, pdf);
            assert_eq!(inspect(bytes), admission);
        }
    })
    .await
}

fn clean_report() -> CopyAudit {
    CopyAudit {
        copy_sha256: digest(COPY),
        true_burn: true,
        audit: PdfAuditResponse {
            faux_redaction_count: 0,
        },
        recoverable_text_count: 0,
    }
}

#[tokio::test]
async fn viewport_and_structural_guard_require_zero_faux_redactions() -> Result<(), BoxError> {
    with_member("pdf.dpv.burn", |member| {
        let admission = inspect(SOURCE);
        let (view, token) = ready(document(&admission));
        let save = Message::SaveRedactedCopy {
            copy_sha256: digest(COPY),
        };
        let verify = |audit: Option<&StructuralAudit<'_>>| {
            member
                .access(SOURCE, Signature::Unsigned)
                .verify_redacted_copy(SOURCE, TARGETS, COPY, audit)
        };
        let rejected = Err(guard::Error::UnverifiedCopy);
        assert_eq!(view.validate(token, save, None), Err(Error::AuditRequired));
        assert_eq!(verify(None), rejected);
        let mut audit = StructuralAudit {
            binding: member.binding,
            source_sha256: digest(SOURCE),
            report: clean_report(),
            revision_count: 1,
            burned: TARGETS,
            extracted_text: "Public",
            decoded_objects: b"2 0 obj (Public) endobj",
        };
        for (faux, recoverable, burn) in [(1, 0, true), (0, 1, true), (0, 0, false)] {
            audit.report.audit.faux_redaction_count = faux;
            audit.report.recoverable_text_count = recoverable;
            audit.report.true_burn = burn;
            assert_eq!(
                view.validate(token, save, Some(&audit.report)),
                Err(Error::AuditRequired)
            );
            assert_eq!(verify(Some(&audit)), rejected);
        }
        audit.report = clean_report();
        let verified = verify(Some(&audit)).unwrap();
        assert_eq!(verified, COPY);
        assert_eq!(view.validate(token, save, Some(&audit.report)), Ok(()));
        let other_digest = digest(b"%PDF-1.7\n2 0 obj (Revised) endobj\n%%EOF\n");
        let other = Message::SaveRedactedCopy {
            copy_sha256: other_digest,
        };
        assert_eq!(
            view.validate(token, other, Some(&audit.report)),
            Err(Error::AuditRequired)
        );
        audit.report.copy_sha256 = other_digest;
        assert_eq!(verify(Some(&audit)), rejected);
        audit.report = clean_report();

        // Zero counts alone cannot certify that the decoded objects are clean.
        audit.decoded_objects = b"metadata\0Case-17\0";
        assert_eq!(verify(Some(&audit)), rejected);
    })
    .await
}

#[test]
fn p01_read_only_survives_render_and_a_clean_copy_report() {
    let admission = inspect(READ_ONLY);
    assert_eq!(
        admission,
        PdfAdmissionOutcome::ReadOnly(vec![PdfReadOnlyReason::CompressedObjectStream])
    );
    let (view, token) = ready(document(&admission));
    let audit = clean_report();
    let save = Message::SaveRedactedCopy {
        copy_sha256: audit.copy_sha256,
    };
    assert_eq!(
        view.validate(token, save, Some(&audit)),
        Err(Error::ReadOnly)
    );
    assert_eq!(
        view.validate(token, Message::OverrideAdmission, None),
        Err(Error::ServerOnly)
    );

    let rejected = inspect(b"%PDF-1.7\n/ObjStm");
    let policy = HostConfig::default().validate().unwrap();
    let result = policy.open(
        ViewportFlag::WasmQualification,
        build(),
        document(&rejected),
    );
    assert_eq!(result.err(), Some(Error::Rejected));
}

#[test]
fn wasm_qualification_requires_opt_in_and_denies_egress_at_both_boundaries() {
    let config = HostConfig::default();
    let policy = config.validate().unwrap();
    let admission = inspect(SOURCE);
    let result = policy.open(ViewportFlag::default(), build(), document(&admission));
    assert_eq!(result.err(), Some(Error::Disabled));
    let enabled = HostConfig {
        default_enabled: true,
        ..config
    };
    assert_eq!(enabled.validate().unwrap_err(), PolicyError::MustDefaultOff);
    let (name, csp) = policy.csp_header();
    assert_eq!(name, "Content-Security-Policy");
    assert_eq!(
        csp,
        "default-src 'none'; connect-src 'none'; script-src 'none'; worker-src 'none'; \
         object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    let relaxed = csp.replace("connect-src 'none'", "connect-src 'self'");
    let widened = HostConfig {
        worker_csp: &relaxed,
        ..config
    };
    assert_eq!(
        widened.validate().unwrap_err(),
        PolicyError::ContentSecurityPolicy
    );
    let online = HostConfig {
        allow_network: true,
        ..config
    };
    assert_eq!(online.validate().unwrap_err(), PolicyError::NetworkEgress);
    let (view, token) = ready(document(&admission));
    assert_eq!(
        view.validate(token, Message::NetworkEgress, None),
        Err(Error::NetworkEgress)
    );
}

#[test]
fn wasm_memory_limit_is_inclusive_and_failed_frames_stay_retired() {
    let mut config = HostConfig::default();
    assert_eq!(config.budget.memory_pages, 4096);
    for pages in [0, MAX_MEMORY_PAGES + 1] {
        config.budget.memory_pages = pages;
        assert_eq!(config.validate().unwrap_err(), PolicyError::MemoryPages);
    }
    let admission = inspect(SOURCE);
    for pages in [1, MAX_MEMORY_PAGES] {
        config.budget.memory_pages = pages;
        let policy = config.validate().unwrap();
        assert_eq!(policy.budget().memory_pages, pages);
        let mut view = policy
            .open(
                ViewportFlag::WasmQualification,
                build(),
                document(&admission),
            )
            .unwrap();
        let at_limit = Usage {
            peak_pages: pages,
            ..USAGE
        };
        let over = Usage {
            peak_pages: pages + 1,
            ..USAGE
        };
        let token = view.begin(RENDER, EXTENT).unwrap();
        assert_eq!(
            view.finish(token, over, Ok(TILE)),
            Err(Error::Worker(WorkerFailure::OutOfMemory))
        );
        assert_eq!(view.finish(token, at_limit, Ok(TILE)), Err(Error::Stale));
        let next = view.begin(RENDER, EXTENT).unwrap();
        assert_eq!(view.finish(next, at_limit, Ok(TILE)), Ok(TILE));
    }
}
