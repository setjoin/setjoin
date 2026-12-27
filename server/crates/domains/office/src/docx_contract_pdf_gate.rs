//! B08 Stage A checks a full contract export in memory. The caller supplies
//! the pinned source, pre-cleanup review totals and complete layout evidence
//! from a trusted renderer. P01 checks the PDF envelope and risk flags only.
//! This module neither parses font streams nor grants permission to export.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{Digest, VersionId};
use setjoin_mime::{
    office::MAX_PREFLIGHT_INPUT_BYTES,
    pdf::{inspect_pdf_package, PdfAdmissionLimits, PdfAdmissionOutcome},
};
use setjoin_office_docx::{
    flow::MAX_PAGES,
    font_table_part_guard::{
        MAX_EMBEDDED_BYTES, MAX_EMBEDDED_FONTS, MAX_EMBEDDED_FONT_BYTES, MAX_FONT_NAME_BYTES,
    },
    pagination::{Margins, Orientation, PageDimensions},
    redline_review_gate::{Blocker, Report},
    sections_part_guard::{MAX_PAGE_TWIPS, MIN_PAGE_TWIPS},
};
use sha2::{Digest as _, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceRevision {
    pub version: VersionId,
    pub sha256: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Page {
    /// One-based physical position, independent of displayed section numbering.
    pub number: usize,
    pub size: PageDimensions,
    pub orientation: Orientation,
    pub margins: Margins,
    /// SHA-256 of ordered content and placements, normalized identically
    /// before and after rendering to catch reflow even at equal page counts.
    pub layout_sha256: Digest,
}

/// The introducing clause and the entire signature block must stay together.
/// All three positions are one-based physical page numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureBlock {
    pub clause_page: usize,
    pub first_page: usize,
    pub last_page: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pagination<'a> {
    pub pages: &'a [Page],
    pub signatures: &'a [SignatureBlock],
}

/// One distinct requested-to-rendered face mapping in first-use order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Font<'a> {
    pub requested: &'a str,
    pub rendered: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportedFont<'a> {
    pub font: Font<'a>,
    /// Decoded font program or subset length. Viewer fallback and a font
    /// descriptor without outlines both count as zero.
    pub embedded_bytes: usize,
}

/// Collected from the final artifact, including its exact byte digest.
pub struct PdfEvidence<'a> {
    pub source: SourceRevision,
    pub pdf_sha256: Digest,
    pub pagination: Pagination<'a>,
    pub fonts: &'a [ExportedFont<'a>],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Warning<'a> {
    Review(Blocker, usize),
    FontSubstitution(Font<'a>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateError {
    SourceSize,
    SourceMismatch,
    PageCount,
    PageOrder,
    PageSize,
    Orientation,
    Margins,
    SignatureLimit,
    InvalidSignature,
    OrphanedSignature,
    FontCount,
    InvalidFont,
    DuplicateFont,
    MissingEmbedding,
    EmbeddingLimit,
    WarningsNotAcknowledged,
    PaginationMismatch,
    FontMismatch,
    PdfAdmission,
    PdfDigestMismatch,
}

#[derive(Debug)]
pub struct Preflight<'a> {
    source: SourceRevision,
    pagination: Pagination<'a>,
    fonts: &'a [Font<'a>],
    warnings: Vec<Warning<'a>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub source: SourceRevision,
    pub pdf_sha256: Digest,
    pub binding_sha256: Digest,
}

fn fits(edge: i32, before: i32, after: i32) -> bool {
    before > 0 && after > 0 && before.checked_add(after).is_some_and(|sum| sum < edge)
}

impl Pagination<'_> {
    fn validate(self) -> Result<(), GateError> {
        if !(1..=MAX_PAGES).contains(&self.pages.len()) {
            return Err(GateError::PageCount);
        }
        if self.signatures.len() > MAX_PAGES {
            return Err(GateError::SignatureLimit);
        }
        for (number, page) in (1..).zip(self.pages) {
            if page.number != number {
                return Err(GateError::PageOrder);
            }
            let width = page.size.width_twips;
            let height = page.size.height_twips;
            let edges = MIN_PAGE_TWIPS..=MAX_PAGE_TWIPS;
            if !edges.contains(&width) || !edges.contains(&height) {
                return Err(GateError::PageSize);
            }
            if match page.orientation {
                Orientation::Portrait => width > height,
                Orientation::Landscape => width < height,
            } {
                return Err(GateError::Orientation);
            }
            let m = page.margins;
            if !fits(width, m.left_twips, m.right_twips)
                || !fits(height, m.top_twips, m.bottom_twips)
            {
                return Err(GateError::Margins);
            }
        }
        for block in self.signatures {
            if block.clause_page == 0
                || block.clause_page > block.first_page
                || block.first_page > block.last_page
                || block.last_page > self.pages.len()
            {
                return Err(GateError::InvalidSignature);
            }
            if block.clause_page != block.last_page {
                return Err(GateError::OrphanedSignature);
            }
        }
        Ok(())
    }
}

fn valid_name(name: &str) -> bool {
    (1..=MAX_FONT_NAME_BYTES).contains(&name.len())
        && name.trim() == name
        && !name.chars().any(char::is_control)
}

/// Run before clean-copy acceptance removes pending decisions. Use the redline
/// report for the pinned revision and the planned final body pagination.
pub fn preflight<'a>(
    source: SourceRevision,
    docx: &[u8],
    review: &Report,
    pagination: Pagination<'a>,
    fonts: &'a [Font<'a>],
) -> Result<Preflight<'a>, GateError> {
    if !(1..=MAX_PREFLIGHT_INPUT_BYTES).contains(&docx.len()) {
        return Err(GateError::SourceSize);
    }
    if Digest(Sha256::digest(docx).into()) != source.sha256 {
        return Err(GateError::SourceMismatch);
    }
    pagination.validate()?;
    if !(1..=MAX_EMBEDDED_FONTS).contains(&fonts.len()) {
        return Err(GateError::FontCount);
    }
    let mut warnings: Vec<_> = review
        .blockers()
        .map(|(kind, count)| Warning::Review(kind, count))
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    for &font in fonts {
        if !valid_name(font.requested) || !valid_name(font.rendered) {
            return Err(GateError::InvalidFont);
        }
        if !seen.insert((font.requested, font.rendered)) {
            return Err(GateError::DuplicateFont);
        }
        if font.requested != font.rendered {
            warnings.push(Warning::FontSubstitution(font));
        }
    }
    Ok(Preflight {
        source,
        pagination,
        fonts,
        warnings,
    })
}

impl<'a> Preflight<'a> {
    pub fn warnings(&self) -> &[Warning<'a>] {
        &self.warnings
    }

    /// Require the exact disclosures presented for this export. The caller
    /// owns user confirmation and the provenance of the renderer's evidence.
    pub fn verify_final(
        &self,
        acknowledged: &[Warning<'_>],
        evidence: &PdfEvidence<'_>,
        pdf: &[u8],
    ) -> Result<Receipt, GateError> {
        if self.warnings() != acknowledged {
            return Err(GateError::WarningsNotAcknowledged);
        }
        if self.source != evidence.source {
            return Err(GateError::SourceMismatch);
        }
        evidence.pagination.validate()?;
        if self.pagination != evidence.pagination {
            return Err(GateError::PaginationMismatch);
        }
        if self.fonts.len() != evidence.fonts.len() {
            return Err(GateError::FontCount);
        }
        let mut remaining = MAX_EMBEDDED_BYTES;
        for (planned, actual) in self.fonts.iter().zip(evidence.fonts) {
            if *planned != actual.font {
                return Err(GateError::FontMismatch);
            }
            if actual.embedded_bytes == 0 {
                return Err(GateError::MissingEmbedding);
            }
            if actual.embedded_bytes > MAX_EMBEDDED_FONT_BYTES {
                return Err(GateError::EmbeddingLimit);
            }
            remaining = remaining
                .checked_sub(actual.embedded_bytes)
                .ok_or(GateError::EmbeddingLimit)?;
        }
        if inspect_pdf_package(pdf, PdfAdmissionLimits::default()).outcome
            != PdfAdmissionOutcome::SafeEditable
        {
            return Err(GateError::PdfAdmission);
        }
        let pdf_sha256 = Digest(Sha256::digest(pdf).into());
        if pdf_sha256 != evidence.pdf_sha256 {
            return Err(GateError::PdfDigestMismatch);
        }
        // Fixed-width fields distinguish identical exports of different revisions.
        let binding = Sha256::new()
            .chain_update(b"setjoin:docx-contract-pdf:v1\0")
            .chain_update(self.source.version.get().to_be_bytes())
            .chain_update(self.source.sha256.0)
            .chain_update(pdf_sha256.0)
            .finalize();
        Ok(Receipt {
            source: self.source,
            pdf_sha256,
            binding_sha256: Digest(binding.into()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_office_docx::{
        pagination::PaperSize,
        redline_review_gate::{evaluate, Access},
        review::{Attribution, ReviewDocument, RevisionKind},
    };

    // Synthetic renderer evidence. P01 requires only an envelope for this fixture.
    const PDF: &[u8] = b"%PDF-1.5\n%%EOF\n";
    const PAGE: Page = Page {
        number: 1,
        size: PageDimensions::A4_PORTRAIT,
        orientation: Orientation::Portrait,
        margins: Margins::all(1440),
        layout_sha256: Digest([1; 32]),
    };
    const PLAN: Pagination<'static> = Pagination {
        pages: &[PAGE],
        signatures: &[],
    };
    const FONT: Font<'static> = Font {
        requested: "Serif",
        rendered: "Serif",
    };
    const EMBEDDED: ExportedFont<'static> = ExportedFont {
        font: FONT,
        embedded_bytes: 1024,
    };

    fn source(version: i64) -> SourceRevision {
        SourceRevision {
            version: VersionId::new(version).unwrap(),
            sha256: Digest::from_hex(
                "584cb925e6ad45273e46037369c5ec3a5d7cfdd409ce13a69e7087f8accd1c79",
            )
            .unwrap(),
        }
    }

    fn clear() -> Report {
        Report {
            totals: Default::default(),
            by_author: vec![],
        }
    }

    fn ready() -> Preflight<'static> {
        preflight(source(7), b"docx", &clear(), PLAN, &[FONT]).unwrap()
    }

    fn evidence<'a>() -> PdfEvidence<'a> {
        PdfEvidence {
            source: source(7),
            pdf_sha256: Digest::from_hex(
                "a8d0e1018556af284f8bd923156b3c04064221c913e9df3ef6732fca4461bda2",
            )
            .unwrap(),
            pagination: PLAN,
            fonts: &[EMBEDDED],
        }
    }

    #[test]
    fn binds_exact_bytes_and_revision_even_when_the_output_is_identical() {
        let mut output = evidence();
        let receipt = ready().verify_final(&[], &output, PDF).unwrap();
        assert_eq!(receipt.source, source(7));
        assert_eq!(receipt.pdf_sha256, output.pdf_sha256);
        assert_eq!(
            receipt.binding_sha256,
            Digest::from_hex("3c45a1b29be1101b53dfa53d9c1c679ec0aa8986e5f82f057e22b5ee33fd0891")
                .unwrap()
        );
        assert_eq!(
            preflight(source(7), b"changed", &clear(), PLAN, &[FONT]).unwrap_err(),
            GateError::SourceMismatch
        );
        assert_eq!(
            ready().verify_final(&[], &output, b"%PDF-1.5\n%%EOF"),
            Err(GateError::PdfDigestMismatch)
        );
        output.source.sha256 = Digest([9; 32]);
        assert_eq!(
            ready().verify_final(&[], &output, PDF),
            Err(GateError::SourceMismatch)
        );
        output.source = source(8);
        assert_eq!(
            ready().verify_final(&[], &output, PDF),
            Err(GateError::SourceMismatch)
        );
        let next = preflight(source(8), b"docx", &clear(), PLAN, &[FONT]).unwrap();
        let next_receipt = next.verify_final(&[], &output, PDF).unwrap();
        assert_ne!(receipt.binding_sha256, next_receipt.binding_sha256);
    }

    #[test]
    fn checks_both_axes_and_positive_printable_area_without_overflow() {
        let check = |page| {
            Pagination {
                pages: &[page],
                ..PLAN
            }
            .validate()
        };
        for edge in [i32::MIN, 0, MIN_PAGE_TWIPS - 1, MAX_PAGE_TWIPS + 1] {
            for size in [
                PageDimensions::new(edge, 12000),
                PageDimensions::new(12000, edge),
            ] {
                assert_eq!(check(Page { size, ..PAGE }), Err(GateError::PageSize));
            }
        }
        let landscape = Page {
            orientation: Orientation::Landscape,
            ..PAGE
        };
        assert_eq!(check(landscape), Err(GateError::Orientation));
        let size = PaperSize::Letter.resolve(Orientation::Landscape);
        assert_eq!(check(Page { size, ..landscape }), Ok(()));
        assert_eq!(check(Page { size, ..PAGE }), Err(GateError::Orientation));
        for margins in [
            Margins::new(0, 1, 1, 1),
            Margins::new(1, -1, 1, 1),
            Margins::new(1, 1, i32::MAX, 1),
            Margins::new(1, 1, 1, i32::MAX),
            Margins::new(1, 1, PAGE.size.height_twips - 1, 1),
            Margins::new(1, 1, 1, PAGE.size.width_twips - 1),
        ] {
            assert_eq!(check(Page { margins, ..PAGE }), Err(GateError::Margins));
        }
    }

    #[test]
    fn detects_detached_and_split_signatures_and_missing_pages() {
        let pages = [PAGE, Page { number: 2, ..PAGE }];
        let check = |clause_page, first_page, last_page| {
            Pagination {
                pages: &pages,
                signatures: &[SignatureBlock {
                    clause_page,
                    first_page,
                    last_page,
                }],
            }
            .validate()
        };
        assert_eq!(check(2, 2, 2), Ok(()));
        assert_eq!(check(1, 2, 2), Err(GateError::OrphanedSignature));
        assert_eq!(check(1, 1, 2), Err(GateError::OrphanedSignature));
        for (a, b, c) in [(0, 1, 1), (2, 1, 1), (1, 2, 1), (1, 1, 3)] {
            assert_eq!(check(a, b, c), Err(GateError::InvalidSignature));
        }
        let plan = Pagination {
            pages: &pages,
            ..PLAN
        };
        let full = preflight(source(7), b"docx", &clear(), plan, &[FONT]).unwrap();
        assert_eq!(
            full.verify_final(&[], &evidence(), PDF),
            Err(GateError::PaginationMismatch)
        );
    }

    #[test]
    fn rejects_reflow_margin_drift_and_duplicate_physical_pages() {
        for page in [
            Page {
                layout_sha256: Digest([2; 32]),
                ..PAGE
            },
            Page {
                margins: Margins::all(1200),
                ..PAGE
            },
        ] {
            let output = PdfEvidence {
                pagination: Pagination {
                    pages: &[page],
                    ..PLAN
                },
                ..evidence()
            };
            assert_eq!(
                ready().verify_final(&[], &output, PDF),
                Err(GateError::PaginationMismatch)
            );
        }
        let duplicate = Pagination {
            pages: &[PAGE, PAGE],
            ..PLAN
        };
        assert_eq!(duplicate.validate(), Err(GateError::PageOrder));
    }

    #[test]
    fn discloses_pending_decisions_and_exact_substitutions_before_finalization() {
        let mut doc = ReviewDocument::from_text("clause").unwrap();
        let by = |id| Attribution::parse(id, "A", "2024-06-15T09:00:00Z").unwrap();
        doc.track_insertion(0, 6, "!", by(1)).unwrap();
        doc.add_comment(by(2), "private", 0, 0, 2).unwrap();
        let report = evaluate(&doc, Access::Editable).unwrap();
        let fallback = Font {
            rendered: "替代",
            ..FONT
        };
        let fonts = [fallback];
        let plan = preflight(source(7), b"docx", &report, PLAN, &fonts).unwrap();
        let warnings = [
            Warning::Review(Blocker::Revision(RevisionKind::Insert), 1),
            Warning::Review(Blocker::UnresolvedComments, 1),
            Warning::FontSubstitution(fallback),
        ];
        assert_eq!(plan.warnings(), warnings);
        let output = PdfEvidence {
            fonts: &[ExportedFont {
                font: fallback,
                ..EMBEDDED
            }],
            ..evidence()
        };
        assert_eq!(
            plan.verify_final(&warnings[..2], &output, PDF),
            Err(GateError::WarningsNotAcknowledged)
        );
        assert!(plan.verify_final(&warnings, &output, PDF).is_ok());
        assert_eq!(
            ready().verify_final(&[], &output, PDF),
            Err(GateError::FontMismatch)
        );
        doc.accept_revision(1).unwrap();
        doc.resolve_comment(2).unwrap();
        let resolved = evaluate(&doc, Access::Editable).unwrap();
        let clean = preflight(source(7), b"docx", &resolved, PLAN, &[FONT]).unwrap();
        assert!(clean.warnings().is_empty());
    }

    #[test]
    fn requires_bounded_unique_faces_and_actual_embedding() {
        let invalid =
            |fonts: &[Font<'_>]| preflight(source(7), b"docx", &clear(), PLAN, fonts).unwrap_err();
        assert_eq!(invalid(&[]), GateError::FontCount);
        assert_eq!(
            invalid(&[FONT; MAX_EMBEDDED_FONTS + 1]),
            GateError::FontCount
        );
        assert_eq!(invalid(&[FONT, FONT]), GateError::DuplicateFont);
        for rendered in ["", " ", "bad\nname", &"a".repeat(MAX_FONT_NAME_BYTES + 1)] {
            assert_eq!(
                invalid(&[Font { rendered, ..FONT }]),
                GateError::InvalidFont
            );
        }
        for (embedded_bytes, reason) in [
            (0, GateError::MissingEmbedding),
            (MAX_EMBEDDED_FONT_BYTES + 1, GateError::EmbeddingLimit),
            (usize::MAX, GateError::EmbeddingLimit),
        ] {
            let output = PdfEvidence {
                fonts: &[ExportedFont {
                    embedded_bytes,
                    ..EMBEDDED
                }],
                ..evidence()
            };
            assert_eq!(ready().verify_final(&[], &output, PDF), Err(reason));
        }
    }

    #[test]
    fn accounts_for_the_combined_embedding_budget() {
        let fonts = ["A", "B", "C", "D", "E"].map(|name| Font {
            requested: name,
            rendered: name,
        });
        let embedded = fonts.map(|font| ExportedFont {
            font,
            embedded_bytes: MAX_EMBEDDED_FONT_BYTES,
        });
        for count in [4, 5] {
            let plan = preflight(source(7), b"docx", &clear(), PLAN, &fonts[..count]).unwrap();
            let output = PdfEvidence {
                fonts: &embedded[..count],
                ..evidence()
            };
            let result = plan.verify_final(&[], &output, PDF);
            if count * MAX_EMBEDDED_FONT_BYTES == MAX_EMBEDDED_BYTES {
                assert!(result.is_ok());
            } else {
                assert_eq!(result, Err(GateError::EmbeddingLimit));
            }
        }
    }

    #[test]
    fn caps_page_and_byte_work_and_refuses_read_only_or_malformed_pdf() {
        for pages in [vec![], vec![PAGE; MAX_PAGES + 1]] {
            assert_eq!(
                Pagination {
                    pages: &pages,
                    ..PLAN
                }
                .validate(),
                Err(GateError::PageCount)
            );
        }
        for docx in [vec![], vec![0; MAX_PREFLIGHT_INPUT_BYTES + 1]] {
            assert_eq!(
                preflight(source(7), &docx, &clear(), PLAN, &[FONT]).unwrap_err(),
                GateError::SourceSize
            );
        }
        let oversized = vec![0; PdfAdmissionLimits::default().max_bytes + 1];
        for pdf in [
            oversized.as_slice(),
            b"",
            b"%PDF-1.5",
            b"%PDF-1.5\n/JS\n%%EOF",
        ] {
            assert_eq!(
                ready().verify_final(&[], &evidence(), pdf),
                Err(GateError::PdfAdmission)
            );
        }
    }
}
