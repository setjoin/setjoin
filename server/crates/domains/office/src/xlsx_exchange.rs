//! C14 read-only review of a proposed workbook copy. The host supplies
//! authenticated pins and retains the original under its existing controls.
//! Reports omit private part paths, names, coordinates and protection settings.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::xlsx_coauthor_policy::WorkbookId;
use setjoin_contracts::ids::{ActorId, Digest, VersionId};
use setjoin_spreadsheet::exchange::{inspect, Boundary, Exchange, Inspection, Protection};
pub use setjoin_spreadsheet::exchange::{Format, Risk, MAX_BYTES};

const MAX_BOUNDARIES: usize = 16_384;
const MAX_RISK_KINDS: usize = 32;

/// Trusted read scope for one immutable Drive version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pin {
    pub actor: ActorId,
    pub workbook: WorkbookId,
    pub version: VersionId,
    pub sha256: Digest,
}

/// Bind the proposed bytes to their source before handing them to the guard.
pub struct Proposal<'a> {
    pub base: Pin,
    pub bytes: &'a [u8],
}

/// Keep the caller's original on every error. Scope failures disclose no inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    WrongScope,
    SourceMismatch,
    LimitExceeded,
    InvalidReceipt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Control {
    ReadOnlyRecommended,
    FileSharing,
    Workbook,
    Sheet,
    HiddenSheet,
    VeryHiddenSheet,
    HiddenRow,
    HiddenColumns,
    DefaultRowsHidden,
    HiddenName,
    EditRange,
}

pub type Counts = BTreeMap<Control, u16>;

fn counts(boundaries: &BTreeSet<Boundary>) -> Result<Counts, Refusal> {
    // Match the engine's per-inspection cap. The result has at most one
    // entry per control kind, regardless of the number or length of names.
    if boundaries.len() > MAX_BOUNDARIES {
        return Err(Refusal::LimitExceeded);
    }
    let mut totals = Counts::new();
    for boundary in boundaries {
        let kind = match &boundary.protection {
            Protection::FileSharing {
                read_only_recommended: true,
                ..
            } => Control::ReadOnlyRecommended,
            Protection::FileSharing { .. } => Control::FileSharing,
            Protection::Workbook(_) => Control::Workbook,
            Protection::Sheet(_) => Control::Sheet,
            Protection::HiddenSheet {
                very_hidden: true, ..
            } => Control::VeryHiddenSheet,
            Protection::HiddenSheet { .. } => Control::HiddenSheet,
            Protection::HiddenRow(_) => Control::HiddenRow,
            Protection::HiddenColumns { .. } => Control::HiddenColumns,
            Protection::DefaultRowsHidden => Control::DefaultRowsHidden,
            Protection::HiddenName { .. } => Control::HiddenName,
            Protection::EditRange { .. } => Control::EditRange,
        };
        let count = totals.entry(kind).or_default();
        *count = count.checked_add(1).ok_or(Refusal::LimitExceeded)?;
    }
    Ok(totals)
}

/// A partial scan can report risks but cannot establish absence of a feature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub format: Format,
    pub sha256: Digest,
    pub byte_len: usize,
    pub risks: BTreeSet<Risk>,
    pub controls: Counts,
}

fn summary(scan: &Inspection) -> Result<Summary, Refusal> {
    // Each directional risk difference is a subset of one of these sets.
    if scan.risks.len() > MAX_RISK_KINDS {
        return Err(Refusal::LimitExceeded);
    }
    Ok(Summary {
        format: scan.format,
        sha256: Digest::from_hex(&scan.sha256).map_err(|_| Refusal::InvalidReceipt)?,
        byte_len: scan.byte_len,
        risks: scan.risks.clone(),
        controls: counts(&scan.boundaries)?,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preflight {
    pub source: Summary,
    pub target: Format,
    pub cross_format: bool,
    /// Eligibility alone never releases bytes.
    pub eligible_for_copy_check: bool,
}

pub struct Plan<'a> {
    pin: Pin,
    source: Exchange<'a>,
    preflight: Preflight,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    pub preflight: Preflight,
    pub candidate: Summary,
    pub target_mismatch: bool,
    /// Evidence absent on the other side, including on partial scans.
    pub missing_risks: BTreeSet<Risk>,
    pub added_risks: BTreeSet<Risk>,
    pub missing_or_changed: Counts,
    pub added_or_changed: Counts,
    pub changed_parts: usize,
    pub preserve_only: bool,
}

pub struct Review<'a> {
    report: Report,
    verified: Option<&'a [u8]>,
}

impl<'a> Plan<'a> {
    pub fn new(pin: Pin, original: &'a [u8], target: Format) -> Result<Self, Refusal> {
        if pin.workbook.tenant_id <= 0 || pin.workbook.document.epoch.0 == 0 {
            return Err(Refusal::WrongScope);
        }
        let source = inspect(original).map_err(|_| Refusal::LimitExceeded)?;
        let receipt = summary(source.inspection())?;
        if receipt.sha256 != pin.sha256 {
            return Err(Refusal::SourceMismatch);
        }
        let plan = source.plan(target);
        let preflight = Preflight {
            source: receipt,
            target,
            cross_format: plan.cross_format,
            eligible_for_copy_check: plan.permits_verification(),
        };
        Ok(Self {
            pin,
            source,
            preflight,
        })
    }

    pub fn preflight(&self) -> &Preflight {
        &self.preflight
    }

    pub fn original(&self) -> &'a [u8] {
        self.source.original()
    }

    /// Supply a fresh, independently authorized pin. Even ineligible plans
    /// can compare evidence, including removed encryption or changed ACLs.
    pub fn review<'b>(&self, live: Pin, proposal: Proposal<'b>) -> Result<Review<'b>, Refusal> {
        if live != self.pin || proposal.base != self.pin {
            return Err(Refusal::WrongScope);
        }
        let checked = self
            .source
            .verify_copy(self.preflight.target, proposal.bytes)
            .map_err(|_| Refusal::LimitExceeded)?;
        // Compare full boundaries before grouping. Equal totals can hide
        // moved rows, a wider edit range or a changed security descriptor.
        let verified = checked.verified_copy();
        let report = Report {
            preflight: self.preflight.clone(),
            candidate: summary(&checked.candidate)?,
            target_mismatch: checked.candidate.format != self.preflight.target,
            missing_risks: checked.missing_risks().collect(),
            added_risks: checked.added_risks().collect(),
            missing_or_changed: counts(&checked.missing_or_changed)?,
            added_or_changed: counts(&checked.added_or_changed)?,
            changed_parts: checked.changed_parts.len(),
            preserve_only: verified.is_none(),
        };
        Ok(Review { report, verified })
    }
}

impl<'a> Review<'a> {
    pub fn report(&self) -> &Report {
        &self.report
    }

    /// Only the exact checked XLSX copy. No authority to edit, run or publish it.
    pub fn verified_copy(&self) -> Option<&'a [u8]> {
        self.verified
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{coauthor::DocumentId, token_hash_bytes};
    use setjoin_contracts::ids::{Generation, MailboxId, NodeId, SpaceId};
    use setjoin_spreadsheet::Workbook;
    use std::io::{Cursor, Read, Write};
    use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

    fn pin(bytes: &[u8]) -> Pin {
        Pin {
            actor: ActorId::new(1).unwrap(),
            workbook: WorkbookId {
                tenant_id: 2,
                document: DocumentId {
                    account_id: MailboxId::new(3).unwrap(),
                    space_id: SpaceId::new(4).unwrap(),
                    node_id: NodeId::new(5).unwrap(),
                    epoch: Generation(6),
                },
            },
            version: VersionId::new(7).unwrap(),
            sha256: Digest::from_hex(&token_hash_bytes(bytes)).unwrap(),
        }
    }

    fn review<'a>(plan: &Plan<'_>, bytes: &'a [u8]) -> Review<'a> {
        let base = pin(plan.original());
        plan.review(base, Proposal { base, bytes }).unwrap()
    }

    type Parts = BTreeMap<String, String>;
    const BOOK: &str = "xl/workbook.xml";
    const SHEET: &str = "xl/worksheets/sheet1.xml";
    const TYPES: &str = "[Content_Types].xml";
    const MIME: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml";

    fn package(parts: &Parts, method: CompressionMethod) -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::DEFAULT.compression_method(method);
        for (path, body) in parts {
            zip.start_file(path.as_str(), options).unwrap();
            zip.write_all(body.as_bytes()).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn replace(parts: &mut Parts, path: &str, old: &str, new: &str) {
        let xml = parts.get_mut(path).unwrap();
        assert!(xml.contains(old));
        *xml = xml.replace(old, new);
    }

    fn protected() -> Parts {
        let mut model = Workbook::new();
        model.add_sheet("PrivateSheet").unwrap();
        let mut zip = ZipArchive::new(Cursor::new(model.to_bytes().unwrap())).unwrap();
        let mut parts = Parts::new();
        for index in 0..zip.len() {
            let mut file = zip.by_index(index).unwrap();
            let mut xml = String::new();
            file.read_to_string(&mut xml).unwrap();
            parts.insert(file.name().unwrap().into_owned(), xml);
        }
        parts.insert(
            BOOK.into(),
            r#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
            xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
            <fileSharing readOnlyRecommended="1"/>
            <workbookProtection lockStructure="1"/>
            <sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/>
            <sheet name="PrivateSheet" sheetId="2" state="veryHidden" r:id="rId2"/></sheets>
            </workbook>"#
                .into(),
        );
        parts.insert(
            SHEET.into(),
            r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
            <sheetData><row r="9" hidden="1"/></sheetData>
            <sheetProtection sheet="1" objects="1"/></worksheet>"#
                .into(),
        );
        parts
    }

    #[test]
    fn lossless_repackaging_releases_only_the_verified_bytes() {
        let parts = protected();
        let bytes = package(&parts, CompressionMethod::Stored);
        let copy = package(&parts, CompressionMethod::Deflated);
        let plan = Plan::new(pin(&bytes), &bytes, Format::Xlsx).unwrap();
        assert!(plan.preflight().eligible_for_copy_check);
        let checked = review(&plan, &copy);
        let report = checked.report();
        assert_eq!(report.candidate.sha256, pin(&copy).sha256);
        assert_ne!(report.preflight.source.sha256, report.candidate.sha256);
        assert_eq!(report.changed_parts, 0);
        assert!(!report.preserve_only);
        assert_eq!(checked.verified_copy(), Some(copy.as_slice()));
        assert_eq!(plan.original(), bytes);
    }

    #[test]
    fn reports_each_relaxed_control_and_rejects_even_unclassified_part_changes() {
        let parts = protected();
        let bytes = package(&parts, CompressionMethod::Stored);
        let plan = Plan::new(pin(&bytes), &bytes, Format::Xlsx).unwrap();
        for (path, old, new, kind) in [
            (
                BOOK,
                r#"readOnlyRecommended="1""#,
                r#"readOnlyRecommended="0""#,
                Control::ReadOnlyRecommended,
            ),
            (
                BOOK,
                r#"lockStructure="1""#,
                r#"lockStructure="0""#,
                Control::Workbook,
            ),
            (BOOK, "veryHidden", "hidden", Control::VeryHiddenSheet),
            (SHEET, r#"hidden="1""#, r#"hidden="0""#, Control::HiddenRow),
            (SHEET, r#"objects="1""#, r#"objects="0""#, Control::Sheet),
        ] {
            let mut changed = parts.clone();
            replace(&mut changed, path, old, new);
            let copy = package(&changed, CompressionMethod::Stored);
            let checked = review(&plan, &copy);
            let report = checked.report();
            assert_eq!(report.missing_or_changed, Counts::from([(kind, 1)]));
            assert_eq!(report.changed_parts, 1);
            assert!(report.preserve_only);
            assert!(checked.verified_copy().is_none());
            assert!(!format!("{report:?}").contains("PrivateSheet"));
        }
        let mut changed = parts;
        changed.insert("custom.xml".into(), "<metadata/>".into());
        let copy = package(&changed, CompressionMethod::Stored);
        let checked = review(&plan, &copy);
        assert!(checked.report().missing_or_changed.is_empty());
        assert_eq!(checked.report().changed_parts, 1);
        assert!(checked.verified_copy().is_none());
        assert_eq!(plan.original(), bytes);
    }

    #[test]
    fn same_count_range_changes_are_visible_without_disclosing_the_range() {
        let mut parts = protected();
        replace(
            &mut parts,
            SHEET,
            "</worksheet>",
            r#"<protectedRanges>
            <protectedRange name="Payroll" sqref="C3:C7" securityDescriptor="private-acl"/>
            </protectedRanges></worksheet>"#,
        );
        let bytes = package(&parts, CompressionMethod::Stored);
        let plan = Plan::new(pin(&bytes), &bytes, Format::Xlsx).unwrap();
        assert!(!plan.preflight().eligible_for_copy_check);
        assert!(review(&plan, &bytes).verified_copy().is_none());
        for (old, new) in [("C3:C7", "C3:C99"), ("private-acl", "changed-acl")] {
            let mut changed = parts.clone();
            replace(&mut changed, SHEET, old, new);
            let copy = package(&changed, CompressionMethod::Stored);
            let checked = review(&plan, &copy);
            let report = checked.report();
            assert_eq!(report.preflight.source.controls, report.candidate.controls);
            assert_eq!(
                report.missing_or_changed,
                Counts::from([(Control::EditRange, 1)])
            );
            assert_eq!(report.added_or_changed, report.missing_or_changed);
            assert!(report.candidate.risks.contains(&Risk::UnsupportedEditRange));
            assert!(checked.verified_copy().is_none());
            let rendered = format!("{report:?}");
            for private in ["Payroll", old, new, SHEET] {
                assert!(!rendered.contains(private));
            }
        }
    }

    #[test]
    fn unsupported_sources_keep_original_and_report_missing_evidence() {
        let clean = Workbook::new().to_bytes().unwrap();
        let mut macros = protected();
        replace(
            &mut macros,
            TYPES,
            MIME,
            "application/vnd.ms-excel.sheet.macroEnabled.main+xml",
        );
        let mut binary = protected();
        replace(
            &mut binary,
            TYPES,
            MIME,
            "application/vnd.ms-excel.sheet.binary.macroEnabled.main",
        );
        for path in [TYPES, "_rels/.rels"] {
            replace(&mut binary, path, "workbook.xml", "workbook.bin");
        }
        binary.remove(BOOK);
        binary.insert("xl/workbook.bin".into(), "inert".into());
        let ods = Parts::from([
            (
                "mimetype".into(),
                "application/vnd.oasis.opendocument.spreadsheet".into(),
            ),
            (
                "content.xml".into(),
                r#"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0">
                <office:body><office:spreadsheet/></office:body></office:document-content>"#.into(),
            ),
        ]);
        let encrypted = Parts::from([("EncryptedPackage".into(), "opaque".into())]);
        let stored = CompressionMethod::Stored;
        for (bytes, format, risk) in [
            (
                vec![9, 8, 4, 0, 0, 6, 5, 0, 10, 0, 0, 0],
                Format::Xls,
                Risk::LegacyBinary,
            ),
            (package(&binary, stored), Format::Xlsb, Risk::BinaryWorkbook),
            (package(&macros, stored), Format::Xlsm, Risk::MacroEnabled),
            (package(&ods, stored), Format::Ods, Risk::OpenDocument),
            (
                package(&encrypted, stored),
                Format::Encrypted,
                Risk::EncryptedPackage,
            ),
            (b"unknown".to_vec(), Format::Unknown, Risk::UnknownFormat),
            (b"PK broken".to_vec(), Format::Unknown, Risk::Malformed),
        ] {
            let plan = Plan::new(pin(&bytes), &bytes, Format::Xlsx).unwrap();
            assert_eq!(plan.preflight().source.format, format);
            assert!(plan.preflight().cross_format);
            assert!(!plan.preflight().eligible_for_copy_check);
            let checked = review(&plan, &clean);
            assert!(checked.report().missing_risks.contains(&risk));
            assert!(checked.verified_copy().is_none());
            assert_eq!(plan.original(), bytes);
        }
    }

    #[test]
    fn requested_target_and_candidate_risks_are_independent() {
        let bytes = Workbook::new().to_bytes().unwrap();
        let base = pin(&bytes);
        let plan = Plan::new(base, &bytes, Format::Ods).unwrap();
        let wrong = review(&plan, &bytes);
        assert!(wrong.report().target_mismatch);
        assert!(wrong.verified_copy().is_none());

        let mut active = protected();
        active.insert("xl/vbaProject.bin".into(), "inert".into());
        let proposal = package(&active, CompressionMethod::Stored);
        let plan = Plan::new(base, &bytes, Format::Xlsx).unwrap();
        let checked = review(&plan, &proposal);
        assert!(!checked.report().target_mismatch);
        assert!(checked.report().added_risks.contains(&Risk::Vba));
        assert!(checked.verified_copy().is_none());
    }

    #[test]
    fn rejects_stale_or_foreign_authority_and_provenance_before_comparison() {
        let bytes = Workbook::new().to_bytes().unwrap();
        let base = pin(&bytes);
        let plan = Plan::new(base, &bytes, Format::Xlsx).unwrap();
        let mut foreign = base;
        foreign.workbook.tenant_id = 9;
        let mut other_file = base;
        other_file.workbook.document.node_id = NodeId::new(10).unwrap();
        let mut changed_epoch = base;
        changed_epoch.workbook.document.epoch = Generation(11);
        for wrong in [
            foreign,
            other_file,
            changed_epoch,
            Pin {
                actor: ActorId::new(12).unwrap(),
                ..base
            },
            Pin {
                version: VersionId::new(13).unwrap(),
                ..base
            },
            pin(b"other"),
        ] {
            for (live, origin) in [(wrong, base), (base, wrong)] {
                let proposal = Proposal {
                    base: origin,
                    bytes: &bytes,
                };
                assert!(matches!(
                    plan.review(live, proposal),
                    Err(Refusal::WrongScope)
                ));
            }
        }
        foreign.workbook.tenant_id = 0;
        assert!(matches!(
            Plan::new(foreign, &bytes, Format::Xlsx),
            Err(Refusal::WrongScope)
        ));
        changed_epoch.workbook.document.epoch = Generation(0);
        assert!(matches!(
            Plan::new(changed_epoch, &bytes, Format::Xlsx),
            Err(Refusal::WrongScope)
        ));
        assert!(matches!(
            Plan::new(base, b"other", Format::Xlsx),
            Err(Refusal::SourceMismatch)
        ));
    }

    #[test]
    fn oversized_inputs_have_no_approval_or_partial_report() {
        let bytes = Workbook::new().to_bytes().unwrap();
        let base = pin(&bytes);
        let plan = Plan::new(base, &bytes, Format::Xlsx).unwrap();
        let oversized = vec![0; MAX_BYTES + 1];
        assert!(matches!(
            Plan::new(base, &oversized, Format::Xlsx),
            Err(Refusal::LimitExceeded)
        ));
        let proposal = Proposal {
            base,
            bytes: &oversized,
        };
        assert!(matches!(
            plan.review(base, proposal),
            Err(Refusal::LimitExceeded)
        ));
        assert_eq!(plan.original(), bytes);
    }
}
