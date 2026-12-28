//! Model the native host releasing a PdfSet copy during offline grace.

use guard_core::offline_posture_guard::{
    Access, Actor, Attestation, Binding, Denial as PostureDenial, Live, OfflinePostureGuard,
    Platform, Policy,
};
use guard_core::pdfset_redaction_client_guard::{
    verify_redacted_copy, Denial as PdfDenial, Pdf, RedactionAudit, Target,
};
use sha2::{Digest, Sha256};

const SOURCE: &[u8] = b"%PDF-1.7\n2 0 obj (orchid) endobj\n4 0 obj (public) endobj\n%%EOF\n";
const COPY: &[u8] = b"%PDF-1.7\n4 0 obj (public) endobj\n%%EOF\n";
const TARGETS: &[Target<'static>] = &[Target {
    object: 2,
    probe: b"orchid",
}];

fn clean_audit() -> RedactionAudit<'static> {
    RedactionAudit {
        source_sha256: Sha256::digest(SOURCE).into(),
        copy_sha256: Sha256::digest(COPY).into(),
        passed: true,
        true_burn: true,
        revision_count: 1,
        faux_redaction_count: 0,
        recoverable_text_count: 0,
        burned: TARGETS,
        extracted_text: "public",
        decoded_objects: b"(public)",
    }
}

const BINDING: Binding = Binding {
    tenant_id: 11,
    owner: 12,
    user_generation: 13,
    device_id: 14,
    enrollment_id: 15,
    enrollment_generation: 16,
    profile_id: 17,
    profile_generation: 18,
    platform: Platform::Windows,
    session_id: [19; 16],
};
const POLICY: Policy = Policy {
    binding: BINDING,
    min_os_version: [12, 1, 0, 0],
    attestation_ttl_secs: 5,
    offline_grace_secs: 10,
};

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Posture(PostureDenial),
    Pdf(PdfDenial),
}

struct Attempt {
    now: i64,
    live: Live,
    proof: Attestation,
}

fn at(now: i64) -> Attempt {
    Attempt {
        now,
        live: Live {
            binding: BINDING,
            checked_at: now,
            account_enabled: true,
            enrollment_active: true,
            profile_enabled: true,
            session_revoked: false,
            revocation_watermark: 0,
            password_changed_at: None,
        },
        proof: Attestation {
            binding: BINDING,
            attested_at: now,
            os_version: POLICY.min_os_version,
            encrypted: true,
            screen_lock_enabled: true,
            compromised: false,
        },
    }
}

impl Attempt {
    fn check(self, guard: &mut OfflinePostureGuard, access: Access) -> Result<(), PostureDenial> {
        let actor = Actor {
            tenant_id: Some(BINDING.tenant_id),
            owner: BINDING.owner,
            generation: BINDING.user_generation,
            session_id: BINDING.session_id,
            direct: true,
        };
        guard.evaluate(
            actor,
            Some(self.live),
            Some(POLICY),
            Some(self.proof),
            access,
            self.now,
        )
    }

    fn release(
        self,
        guard: &mut OfflinePostureGuard,
        audit: Option<&RedactionAudit<'_>>,
    ) -> Result<&'static [u8], Refusal> {
        // Observe revocation even when the audit is missing on this attempt.
        self.check(guard, Access::Offline)
            .map_err(Refusal::Posture)?;
        verify_redacted_copy(
            Pdf::SafeEditable(SOURCE),
            Pdf::SafeEditable(COPY),
            TARGETS,
            audit,
        )
        .map_err(Refusal::Pdf)
    }
}

fn signed_in() -> OfflinePostureGuard {
    let mut guard = OfflinePostureGuard::new(BINDING, 100, 200).expect("valid session");
    at(100)
        .check(&mut guard, Access::Online)
        .expect("initial sign-in");
    guard
}

#[test]
fn offline_releases_require_a_clean_audit_each_time_and_never_extend_grace() {
    let mut guard = signed_in();
    let clean = clean_audit();
    assert_eq!(at(101).release(&mut guard, Some(&clean)), Ok(COPY));
    assert_eq!(
        at(102).release(&mut guard, None),
        Err(Refusal::Pdf(PdfDenial::MissingAudit))
    );

    let mut failed = clean_audit();
    failed.passed = false;
    let mut faux = clean_audit();
    faux.faux_redaction_count = 1;
    let mut overlay = clean_audit();
    overlay.true_burn = false;
    let mut recoverable = clean_audit();
    recoverable.decoded_objects = b"(orchid)";
    for (audit, denial) in [
        (failed, PdfDenial::AuditMismatch),
        (faux, PdfDenial::FauxRedaction),
        (overlay, PdfDenial::FauxRedaction),
        (recoverable, PdfDenial::RecoverableText),
    ] {
        assert_eq!(
            at(103).release(&mut guard, Some(&audit)),
            Err(Refusal::Pdf(denial))
        );
    }

    assert_eq!(at(109).release(&mut guard, Some(&clean)), Ok(COPY));
    assert_eq!(
        at(110).release(&mut guard, Some(&clean)),
        Err(Refusal::Posture(PostureDenial::OfflineExpired))
    );
}

#[test]
fn clean_copy_requires_current_authority_and_session_bound_attestation() {
    let mut guard = signed_in();
    let audit = clean_audit();
    let mut stale_live = at(101);
    stale_live.live.checked_at = 100;
    let mut foreign = at(102);
    foreign.proof.binding.device_id += 1;
    let mut expired = at(105);
    expired.proof.attested_at = 100;
    for (attempt, denial) in [
        (stale_live, PostureDenial::Unavailable),
        (foreign, PostureDenial::BindingMismatch),
        (expired, PostureDenial::InvalidAttestation),
    ] {
        assert_eq!(
            attempt.release(&mut guard, Some(&audit)),
            Err(Refusal::Posture(denial))
        );
    }
    assert_eq!(at(106).release(&mut guard, Some(&audit)), Ok(COPY));
}

#[test]
fn noncompliant_device_loses_grace_until_online_recovery() {
    let mut guard = signed_in();
    let audit = clean_audit();
    let mut unlocked = at(101);
    unlocked.proof.screen_lock_enabled = false;
    assert_eq!(
        unlocked.release(&mut guard, Some(&audit)),
        Err(Refusal::Posture(PostureDenial::Noncompliant))
    );
    assert_eq!(
        at(102).release(&mut guard, Some(&audit)),
        Err(Refusal::Posture(PostureDenial::OfflineExpired))
    );
    assert_eq!(at(103).check(&mut guard, Access::Online), Ok(()));
    assert_eq!(at(104).release(&mut guard, Some(&audit)), Ok(COPY));
}

#[test]
fn simultaneous_audit_loss_and_revocation_block_even_a_corrected_retry() {
    let mut guard = signed_in();
    let audit = clean_audit();
    assert_eq!(at(101).release(&mut guard, Some(&audit)), Ok(COPY));
    let mut revoked = at(102);
    revoked.live.session_revoked = true;
    assert_eq!(
        revoked.release(&mut guard, None),
        Err(Refusal::Posture(PostureDenial::Revoked))
    );
    assert_eq!(
        at(103).release(&mut guard, Some(&audit)),
        Err(Refusal::Posture(PostureDenial::Revoked))
    );
}
