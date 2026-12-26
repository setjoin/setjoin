//! Admission for one Notes revision, potentially spanning several PDF sheets.
//! Supply a complete, trusted inventory after Notes admission. Never fetch URLs,
//! resolve mail or interpret text as markup or PDF operators. Only local raster
//! attachments may be embedded. Recheck live access and enforce the planned
//! lengths, dimensions and sheet count when rendering and before delivery.
#![forbid(unsafe_code)]

use crate::canonical::{FILES_MAX, UPLOAD_BYTES_MAX};
use crate::notes_workspace_facade::{MAX_GRANTS, MAX_MAIL_REFS};
use crate::ocr_text_budget_guard::{self as ocr, MAX_IMAGE_PIXELS};
use crate::recovery::{LiveAccess, PageId, Policy, Protection};
use crate::section_export_plan::{self as export, Audience, Id};
use crate::section_password_lock::{Activity, PasswordVerifier, SectionPasswordLock};
use std::time::Duration;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub notebook_id: Id,
    pub page_id: Id,
}

/// Bind the resolver to the verified principal and tenant. Its external page
/// decision must include explicit export permission, even for a shared editor.
pub struct Access<'a> {
    pub tenant_id: i64,
    pub guest: bool,
    pub resources: &'a dyn export::Access,
    pub unlock: Option<UnlockProof<'a>>,
}

/// A borrowed session gate, never a reusable "unlocked" flag.
pub struct UnlockProof<'a> {
    scope: Scope,
    now: Duration,
    gate: &'a mut dyn Gate,
}

impl<'a> UnlockProof<'a> {
    /// Use the gate's trusted scope and monotonic clock, never path parameters.
    pub fn new<V: PasswordVerifier>(
        scope: Scope,
        now: Duration,
        gate: &'a mut SectionPasswordLock<V>,
    ) -> Self {
        Self { scope, now, gate }
    }
}

trait Gate {
    fn verify(&mut self, now: Duration, live: LiveAccess) -> bool;
}

impl<V: PasswordVerifier> Gate for SectionPasswordLock<V> {
    fn verify(&mut self, now: Duration, live: LiveAccess) -> bool {
        // Check actor, owner, section, expiry and revocation without renewal.
        self.with_unlocked(now, live, Activity::Background, |_| Ok(()))
            .is_ok()
    }
}

#[derive(Clone, Copy)]
pub enum ImageSource<'a> {
    Attachment(Id),
    /// Untrusted image references of any scheme, including relative paths.
    Url(&'a str),
}

#[derive(Clone, Copy)]
pub struct Image<'a> {
    pub source: ImageSource<'a>,
    pub width: u64,
    pub height: u64,
    /// Measured encoded raster payload embedded verbatim in the PDF.
    pub bytes: u64,
}

pub struct Snapshot<'a> {
    pub tenant_id: i64,
    pub notebook_id: Id,
    pub revision: i64,
    pub live: LiveAccess,
    /// Include blank sheets and repeated image occurrences.
    pub pages: usize,
    pub images: &'a [Image<'a>],
    /// Everything except the raster payloads, including framing and trailer.
    pub non_image_bytes: u64,
    /// Strip links to plain labels before planning. No actionable URI survives.
    pub uri_actions: &'a [&'a str],
}

/// Inclusive aggregate ceilings. A zero image budget permits text-only PDFs.
/// The asset budget must fit within the overall PDF budget.
#[derive(Clone, Copy)]
pub struct Limits {
    pub pages: usize,
    pub images: usize,
    pub pixels: u64,
    pub asset_bytes: u64,
    pub pdf_bytes: u64,
}

pub const MAX_LIMITS: Limits = Limits {
    pages: crate::ink_pdf_export_plan::MAX_PAGES,
    images: FILES_MAX,
    pixels: ocr::MAX_LIMITS.pixels,
    asset_bytes: UPLOAD_BYTES_MAX,
    pdf_bytes: UPLOAD_BYTES_MAX,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportError {
    Denied,
    PolicyBlocked(Policy),
    InvalidLimits,
    UnsafeUrl,
    InvalidImage,
    PageLimit,
    ImageLimit,
    PixelLimit,
    AssetByteLimit,
    PdfByteLimit,
    AuditUnavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Usage {
    pub pages: usize,
    pub images: usize,
    pub pixels: u64,
    pub asset_bytes: u64,
    pub pdf_bytes: u64,
}

/// Internal only. Denials omit even partial counts and all resource identities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditSummary {
    Denied(ExportError),
    Admitted(Usage),
}

fn authorize<'a>(
    target: Scope,
    page: &Snapshot<'_>,
    access: Access<'a>,
) -> Result<Option<UnlockProof<'a>>, ExportError> {
    let live = &page.live;
    let key = live.key;
    let actor = access.resources.actor();
    let matches_page = match key.page {
        PageId::PrivateOriginal(id) => id == target.page_id && live.grants.is_empty(),
        PageId::SharedCopy(id) => id == target.page_id,
    };
    if target.tenant_id <= 0
        || target.tenant_id != access.tenant_id
        || target.tenant_id != page.tenant_id
        || target.notebook_id == [0; 16]
        || target.notebook_id != page.notebook_id
        || target.page_id == [0; 16]
        || !matches_page
        || key.section == [0; 16]
        || page.revision <= 0
        || key.owner <= 0
        || actor <= 0
        || actor != live.actor
        || access.guest
    {
        return Err(ExportError::Denied);
    }
    if live.grants.len() > MAX_GRANTS
        || live.readable_mail.len() > MAX_MAIL_REFS
        || live.grants.keys().any(|&id| id <= 0 || id == key.owner)
        || (actor != key.owner && !live.grants.contains_key(&actor))
        || !access.resources.can_export_page(
            target.notebook_id,
            key.section,
            target.page_id,
            page.revision,
            Audience::External,
        )
    {
        return Err(ExportError::Denied);
    }
    if live.policy != Policy::Clear {
        return Err(ExportError::PolicyBlocked(live.policy));
    }
    match (live.protection, access.unlock) {
        (Protection::Open, _) => Ok(None),
        (Protection::UnlockedFor(id), Some(proof)) if id == actor && proof.scope == target => {
            Ok(Some(proof))
        }
        _ => Err(ExportError::Denied),
    }
}

fn validate_limits(limits: Limits) -> Result<(), ExportError> {
    if !(1..=MAX_LIMITS.pages).contains(&limits.pages)
        || limits.images > MAX_LIMITS.images
        || limits.pixels > MAX_LIMITS.pixels
        || limits.asset_bytes > MAX_LIMITS.asset_bytes
        || limits.asset_bytes > limits.pdf_bytes
        || !(1..=MAX_LIMITS.pdf_bytes).contains(&limits.pdf_bytes)
    {
        return Err(ExportError::InvalidLimits);
    }
    Ok(())
}

fn measure(page: &Snapshot<'_>, limits: Limits) -> Result<Usage, ExportError> {
    if !page.uri_actions.is_empty() {
        return Err(ExportError::UnsafeUrl);
    }
    if !(1..=limits.pages).contains(&page.pages) {
        return Err(ExportError::PageLimit);
    }
    if page.images.len() > limits.images {
        return Err(ExportError::ImageLimit);
    }
    if page.non_image_bytes == 0 {
        return Err(ExportError::PdfByteLimit);
    }
    let mut pixels = 0u64;
    let mut asset_bytes = 0u64;
    for image in page.images {
        let ImageSource::Attachment(id) = image.source else {
            return Err(ExportError::UnsafeUrl);
        };
        if id == [0; 16] || image.width == 0 || image.height == 0 || image.bytes == 0 {
            return Err(ExportError::InvalidImage);
        }
        let area = image
            .width
            .checked_mul(image.height)
            .filter(|&n| n <= MAX_IMAGE_PIXELS)
            .ok_or(ExportError::PixelLimit)?;
        pixels = pixels
            .checked_add(area)
            .filter(|&n| n <= limits.pixels)
            .ok_or(ExportError::PixelLimit)?;
        asset_bytes = asset_bytes
            .checked_add(image.bytes)
            .filter(|&n| n <= limits.asset_bytes)
            .ok_or(ExportError::AssetByteLimit)?;
    }
    let pdf_bytes = page
        .non_image_bytes
        .checked_add(asset_bytes)
        .filter(|&n| n <= limits.pdf_bytes)
        .ok_or(ExportError::PdfByteLimit)?;
    Ok(Usage {
        pages: page.pages,
        images: page.images.len(),
        pixels,
        asset_bytes,
        pdf_bytes,
    })
}

fn prepare(
    target: Scope,
    page: Snapshot<'_>,
    access: Access<'_>,
    limits: Limits,
) -> Result<Usage, ExportError> {
    // Invalid configuration reveals nothing about the page or its protection.
    validate_limits(limits)?;
    let resources = access.resources;
    let proof = authorize(target, &page, access)?;
    // Finish all arithmetic before advancing the session clock. Until the gate
    // confirms the unlock, even the failing limit could disclose page details.
    let usage = measure(&page, limits).map_err(|error| {
        if proof.is_some() {
            ExportError::Denied
        } else {
            error
        }
    })?;
    if let Some(proof) = proof {
        if !proof.gate.verify(proof.now, page.live) {
            return Err(ExportError::Denied);
        }
    }
    for image in page.images {
        let ImageSource::Attachment(id) = image.source else {
            return Err(ExportError::UnsafeUrl);
        };
        if !resources.can_export_attachment(target.page_id, id, Audience::External) {
            return Err(ExportError::Denied);
        }
    }
    Ok(usage)
}

/// Record one decision, including policy refusals. Acknowledge only after the
/// trusted sink accepts it. Admission describes a plan, never delivery.
pub fn plan_page_export_pdf(
    target: Scope,
    page: Snapshot<'_>,
    access: Access<'_>,
    limits: Limits,
    audit: impl FnOnce(AuditSummary) -> bool,
) -> Result<Usage, ExportError> {
    let result = prepare(target, page, access, limits);
    if !audit(match result {
        Ok(usage) => AuditSummary::Admitted(usage),
        Err(error) => AuditSummary::Denied(error),
    }) {
        return Err(ExportError::AuditUnavailable);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::{Grants, PageKey, Role};

    const TARGET: Scope = Scope {
        tenant_id: 7,
        notebook_id: [2; 16],
        page_id: [3; 16],
    };
    const SECTION: Id = [4; 16];
    const OWNER: i64 = 101;
    const MEMBER: i64 = 202;
    const IMAGE: Image<'static> = Image {
        source: ImageSource::Attachment([5; 16]),
        width: 3,
        height: 4,
        bytes: 15,
    };
    const LIMITS: Limits = Limits {
        pages: 2,
        images: 2,
        pixels: 24,
        asset_bytes: 30,
        pdf_bytes: 130,
    };

    struct Resolver(i64);

    impl export::Access for Resolver {
        fn actor(&self) -> i64 {
            self.0
        }

        fn can_export_page(
            &self,
            book: Id,
            section: Id,
            page: Id,
            revision: i64,
            audience: Audience,
        ) -> bool {
            book == TARGET.notebook_id
                && section == SECTION
                && page == TARGET.page_id
                && revision == 6
                && audience == Audience::External
                && matches!(self.0, OWNER | MEMBER)
        }

        fn can_export_attachment(&self, page: Id, file: Id, audience: Audience) -> bool {
            page == TARGET.page_id && file == [5; 16] && audience == Audience::External
        }

        fn can_read_mail(&self, _: Id, _: Id) -> bool {
            panic!("PDF export must never resolve mail")
        }
    }

    fn access(resources: &Resolver) -> Access<'_> {
        Access {
            tenant_id: TARGET.tenant_id,
            resources,
            guest: false,
            unlock: None,
        }
    }

    fn page(actor: i64) -> Snapshot<'static> {
        let shared = actor != OWNER;
        Snapshot {
            tenant_id: TARGET.tenant_id,
            notebook_id: TARGET.notebook_id,
            revision: 6,
            live: LiveAccess {
                key: PageKey {
                    owner: OWNER,
                    section: SECTION,
                    page: if shared {
                        PageId::SharedCopy(TARGET.page_id)
                    } else {
                        PageId::PrivateOriginal(TARGET.page_id)
                    },
                },
                actor,
                protection: Protection::Open,
                policy: Policy::Clear,
                grants: if shared {
                    Grants::from([(actor, Role::Editor)])
                } else {
                    Grants::new()
                },
                readable_mail: Default::default(),
            },
            pages: 2,
            images: &[IMAGE; 2],
            non_image_bytes: 100,
            uri_actions: &[],
        }
    }

    fn check(page: Snapshot<'_>, access: Access<'_>, limits: Limits) -> Result<Usage, ExportError> {
        let mut event = None;
        let result = plan_page_export_pdf(TARGET, page, access, limits, |summary| {
            event = Some(summary);
            true
        });
        assert_eq!(
            event,
            Some(match result {
                Ok(usage) => AuditSummary::Admitted(usage),
                Err(error) => AuditSummary::Denied(error),
            })
        );
        result
    }

    fn owner(page: Snapshot<'_>) -> Result<Usage, ExportError> {
        check(page, access(&Resolver(OWNER)), LIMITS)
    }

    #[test]
    fn scope_and_live_revision_must_match_even_for_owner() {
        for target in [
            Scope {
                tenant_id: 8,
                ..TARGET
            },
            Scope {
                notebook_id: [9; 16],
                ..TARGET
            },
            Scope {
                page_id: [9; 16],
                ..TARGET
            },
        ] {
            assert_eq!(
                plan_page_export_pdf(
                    target,
                    page(OWNER),
                    access(&Resolver(OWNER)),
                    LIMITS,
                    |_| true
                ),
                Err(ExportError::Denied)
            );
        }
        let mut foreign = access(&Resolver(OWNER));
        foreign.tenant_id = 8;
        assert_eq!(
            check(page(OWNER), foreign, LIMITS),
            Err(ExportError::Denied)
        );
        let mut stale = page(OWNER);
        stale.revision = 5;
        assert_eq!(owner(stale), Err(ExportError::Denied));
        assert_eq!(owner(page(MEMBER)), Err(ExportError::Denied));
    }

    #[test]
    fn membership_and_export_grants_are_independent_and_never_cover_guests() {
        for actor in [OWNER, MEMBER] {
            let resolver = Resolver(actor);
            assert!(check(page(actor), access(&resolver), LIMITS).is_ok());
            let mut guest = access(&resolver);
            guest.guest = true;
            assert_eq!(check(page(actor), guest, LIMITS), Err(ExportError::Denied));
        }
        let mut revoked = page(MEMBER);
        revoked.live.grants.clear();
        assert_eq!(
            check(revoked, access(&Resolver(MEMBER)), LIMITS),
            Err(ExportError::Denied)
        );
        let mut private = page(MEMBER);
        private.live.key.page = PageId::PrivateOriginal(TARGET.page_id);
        assert_eq!(
            check(private, access(&Resolver(MEMBER)), LIMITS),
            Err(ExportError::Denied)
        );
        assert_eq!(
            check(page(303), access(&Resolver(303)), LIMITS),
            Err(ExportError::Denied)
        );
        let unauthorized = Image {
            source: ImageSource::Attachment([6; 16]),
            ..IMAGE
        };
        assert_eq!(
            owner(Snapshot {
                images: &[IMAGE, unauthorized],
                ..page(OWNER)
            }),
            Err(ExportError::Denied)
        );
    }

    #[test]
    fn holds_are_audited_before_inventory_and_failed_audit_withholds_usage() {
        for policy in [Policy::LegalHold, Policy::Retention] {
            let mut held = page(OWNER);
            held.live.policy = policy;
            held.live.protection = Protection::Locked;
            held.pages = 0;
            assert_eq!(owner(held), Err(ExportError::PolicyBlocked(policy)));
        }
        for policy in [Policy::Clear, Policy::LegalHold] {
            let mut source = page(OWNER);
            source.live.policy = policy;
            let result =
                plan_page_export_pdf(TARGET, source, access(&Resolver(OWNER)), LIMITS, |_| false);
            assert_eq!(result, Err(ExportError::AuditUnavailable));
        }
    }

    struct Verifier;

    impl PasswordVerifier for Verifier {
        fn verify_constant_time(&self, _: &[u8]) -> bool {
            true
        }
    }

    #[test]
    fn protection_flags_alone_never_admit_even_the_owner() {
        for actor in [OWNER, MEMBER] {
            for protection in [Protection::Locked, Protection::UnlockedFor(actor)] {
                let mut source = page(actor);
                source.live.protection = protection;
                assert_eq!(
                    check(source, access(&Resolver(actor)), LIMITS),
                    Err(ExportError::Denied)
                );
            }
        }
    }

    #[test]
    fn live_proof_is_scoped_expires_without_renewal_and_cannot_override_locked() {
        let ttl = Duration::from_secs(10);
        let mut gate = SectionPasswordLock::new(OWNER, SECTION, MEMBER, ttl, Verifier).unwrap();
        gate.unlock(Duration::ZERO, b"x").unwrap();
        let mut attempt = |actor, protection, scope, now| {
            let mut source = page(actor);
            source.live.protection = protection;
            let resolver = Resolver(actor);
            let mut viewer = access(&resolver);
            viewer.unlock = Some(UnlockProof::new(scope, now, &mut gate));
            check(source, viewer, LIMITS)
        };
        let now = Duration::from_secs(9);
        let unlocked = Protection::UnlockedFor(MEMBER);
        let denied = Err(ExportError::Denied);
        assert_eq!(attempt(MEMBER, Protection::Locked, TARGET, now), denied);
        assert_eq!(
            attempt(MEMBER, Protection::UnlockedFor(OWNER), TARGET, now),
            denied
        );
        assert_eq!(
            attempt(OWNER, Protection::UnlockedFor(OWNER), TARGET, now),
            denied
        );
        assert_eq!(
            attempt(
                MEMBER,
                unlocked,
                Scope {
                    tenant_id: 8,
                    ..TARGET
                },
                now
            ),
            denied
        );
        assert!(attempt(MEMBER, unlocked, TARGET, now).is_ok());
        assert_eq!(attempt(MEMBER, unlocked, TARGET, ttl), denied);
    }

    #[test]
    fn bad_inventory_cannot_probe_protected_content_or_advance_the_clock() {
        let ttl = Duration::from_secs(10);
        let mut gate = SectionPasswordLock::new(OWNER, SECTION, OWNER, ttl, Verifier).unwrap();
        gate.unlock(Duration::ZERO, b"x").unwrap();
        let mut source = page(OWNER);
        source.live.protection = Protection::UnlockedFor(OWNER);
        source.non_image_bytes = u64::MAX;
        let mut viewer = access(&Resolver(OWNER));
        viewer.unlock = Some(UnlockProof::new(TARGET, ttl, &mut gate));
        assert_eq!(check(source, viewer, LIMITS), Err(ExportError::Denied));
        assert!(!gate.is_locked(Duration::from_secs(1)));
    }

    #[test]
    fn counts_repeated_images_and_pdf_framing_at_inclusive_limits() {
        assert_eq!(
            owner(page(OWNER)),
            Ok(Usage {
                pages: 2,
                images: 2,
                pixels: 24,
                asset_bytes: 30,
                pdf_bytes: 130,
            })
        );
        for (limits, error) in [
            (Limits { pages: 1, ..LIMITS }, ExportError::PageLimit),
            (
                Limits {
                    images: 1,
                    ..LIMITS
                },
                ExportError::ImageLimit,
            ),
            (
                Limits {
                    pixels: 23,
                    ..LIMITS
                },
                ExportError::PixelLimit,
            ),
            (
                Limits {
                    asset_bytes: 29,
                    ..LIMITS
                },
                ExportError::AssetByteLimit,
            ),
            (
                Limits {
                    pdf_bytes: 129,
                    ..LIMITS
                },
                ExportError::PdfByteLimit,
            ),
        ] {
            assert_eq!(
                check(page(OWNER), access(&Resolver(OWNER)), limits),
                Err(error)
            );
        }
        let mut text = page(OWNER);
        text.images = &[];
        let limits = Limits {
            images: 0,
            pixels: 0,
            asset_bytes: 0,
            ..LIMITS
        };
        assert!(check(text, access(&Resolver(OWNER)), limits).is_ok());
    }

    #[test]
    fn invalid_limits_are_audited_equally_without_advancing_the_unlock_clock() {
        let ttl = Duration::from_secs(10);
        let mut gate = SectionPasswordLock::new(OWNER, SECTION, OWNER, ttl, Verifier).unwrap();
        gate.unlock(Duration::ZERO, b"x").unwrap();
        for limits in [
            Limits { pages: 0, ..LIMITS },
            Limits {
                pdf_bytes: 29,
                ..LIMITS
            },
            Limits {
                images: usize::MAX,
                ..LIMITS
            },
            Limits {
                pixels: u64::MAX,
                ..LIMITS
            },
            Limits {
                asset_bytes: u64::MAX,
                ..LIMITS
            },
            Limits {
                pdf_bytes: u64::MAX,
                ..LIMITS
            },
        ] {
            assert_eq!(
                check(page(OWNER), access(&Resolver(OWNER)), limits),
                Err(ExportError::InvalidLimits)
            );
            let mut source = page(OWNER);
            source.live.protection = Protection::UnlockedFor(OWNER);
            let mut viewer = access(&Resolver(OWNER));
            viewer.unlock = Some(UnlockProof::new(TARGET, ttl, &mut gate));
            assert_eq!(
                check(source, viewer, limits),
                Err(ExportError::InvalidLimits)
            );
        }
        assert!(!gate.is_locked(Duration::from_secs(1)));
    }

    #[test]
    fn rejects_empty_sheets_and_overflows() {
        assert_eq!(
            owner(Snapshot {
                pages: 0,
                ..page(OWNER)
            }),
            Err(ExportError::PageLimit)
        );
        assert_eq!(
            owner(Snapshot {
                non_image_bytes: u64::MAX,
                ..page(OWNER)
            }),
            Err(ExportError::PdfByteLimit)
        );
        for (image, error) in [
            (Image { width: 0, ..IMAGE }, ExportError::InvalidImage),
            (Image { bytes: 0, ..IMAGE }, ExportError::InvalidImage),
            (
                Image {
                    width: u64::MAX,
                    ..IMAGE
                },
                ExportError::PixelLimit,
            ),
            (
                Image {
                    width: MAX_IMAGE_PIXELS,
                    ..IMAGE
                },
                ExportError::PixelLimit,
            ),
            (
                Image {
                    bytes: u64::MAX,
                    ..IMAGE
                },
                ExportError::AssetByteLimit,
            ),
        ] {
            let source = Snapshot {
                images: &[IMAGE, image],
                ..page(OWNER)
            };
            assert_eq!(
                check(source, access(&Resolver(OWNER)), MAX_LIMITS),
                Err(error)
            );
        }
    }

    #[test]
    fn rejects_all_url_images_and_active_links_without_parsing_or_logging_them() {
        for url in [
            "JaVaScRiPt:alert(1)",
            "java\tscript:secret",
            "//example.org/pixel",
            "https://example.org/private",
            "file:///private",
            "data:image/svg+xml,...",
        ] {
            let image = Image {
                source: ImageSource::Url(url),
                ..IMAGE
            };
            let unsafe_url = Err(ExportError::UnsafeUrl);
            assert_eq!(
                owner(Snapshot {
                    images: &[image],
                    ..page(OWNER)
                }),
                unsafe_url
            );
            assert_eq!(
                owner(Snapshot {
                    uri_actions: &[url],
                    ..page(OWNER)
                }),
                unsafe_url
            );
        }
    }
}
