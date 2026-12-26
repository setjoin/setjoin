//! Inventory XML metadata only. No formula evaluation or entity resolution.

use std::collections::BTreeMap;

use roxmltree::{Document, Node, ParsingOptions};

use super::package::{markers, Inventory};
use super::{digest, Boundary, Format, Inspection, Protection, Risk, Settings};
use crate::xlsx::{
    CONTENT_TYPES_PART, CONTENT_TYPE_WORKBOOK, REL_TYPE_OFFICE_DOCUMENT, ROOT_RELS_PART,
    WORKBOOK_PART,
};
use crate::xml::{CONTENT_TYPES_NS, MAIN_NS, REL_NS};
use crate::CellAddr;

const STRICT_NS: &str = "http://purl.oclc.org/ooxml/spreadsheetml/main";
const ODF_OFFICE: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
const MAX_NODES: u32 = 250_000;
const MAX_DEPTH: usize = 64;
const MAX_BOUNDARIES: usize = 16_384;

// roxmltree 0.21 reserves space for every '<' and '=' before applying its
// node limit. Bound both counts, including delimiters outside actual tags.
fn check_xml_budget(data: &[u8]) -> Result<(), Risk> {
    const MAX_DELIMITERS: usize = 2 * MAX_NODES as usize;
    let (mut lt_count, mut eq_count) = (0, 0);
    let mut header_equals = 0;
    let mut in_header = false;
    let mut quote = None;
    for &byte in data {
        match byte {
            b'<' => {
                lt_count += 1;
                in_header = true;
                header_equals = 0;
                quote = None;
            }
            b'=' => {
                eq_count += 1;
                header_equals += usize::from(in_header);
            }
            b'\'' | b'"' if in_header && quote.is_none() => quote = Some(byte),
            _ if quote == Some(byte) => quote = None,
            b'>' if quote.is_none() => in_header = false,
            _ => {}
        }
        if lt_count > MAX_DELIMITERS || eq_count > MAX_DELIMITERS || header_equals > 256 {
            return Err(Risk::LimitExceeded);
        }
    }
    Ok(())
}

pub(super) fn scan(
    path: &str,
    data: &[u8],
    inventory: &mut Inventory,
    report: &mut Inspection,
) -> Result<(), Risk> {
    let remaining = MAX_NODES.saturating_sub(inventory.nodes);
    if remaining == 0 {
        return Err(Risk::LimitExceeded);
    }
    check_xml_budget(data)?;
    let text = std::str::from_utf8(data).map_err(|_| Risk::Malformed)?;
    if text.matches("xmlns").nth(128).is_some() {
        return Err(Risk::LimitExceeded);
    }
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: remaining,
            entity_resolver: None,
        },
    )
    .map_err(|err| match err {
        roxmltree::Error::NodesLimitReached => Risk::LimitExceeded,
        _ => Risk::Malformed,
    })?;
    inventory.nodes = inventory
        .nodes
        .saturating_add(doc.descendants().count() as u32);
    let root = doc.root_element();
    if path == ROOT_RELS_PART && root.has_tag_name((REL_NS, "Relationships")) {
        for rel in root
            .children()
            .filter(|n| n.has_tag_name((REL_NS, "Relationship")))
        {
            if matches!(
                rel.attribute("Type"),
                Some(
                    REL_TYPE_OFFICE_DOCUMENT
                        | "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument"
                )
            ) {
                let target = rel.attribute("Target").ok_or(Risk::Malformed)?;
                let path = target.strip_prefix('/').unwrap_or(target);
                if inventory.main_target.replace(path.to_owned()).is_some() {
                    report.risks.insert(Risk::ConflictingFormats);
                }
            }
        }
    }
    if path == WORKBOOK_PART {
        inventory.workbook = root.tag_name().name() == "workbook" && is_main(root);
    }
    if path == "content.xml" {
        inventory.spreadsheet = root.has_tag_name((ODF_OFFICE, "document-content"))
            && root
                .descendants()
                .any(|n| n.has_tag_name((ODF_OFFICE, "spreadsheet")));
    }
    for node in doc.descendants().filter(Node::is_element) {
        if node.ancestors().nth(MAX_DEPTH + 1).is_some() {
            return Err(Risk::LimitExceeded);
        }
        // Retain MIME evidence even for unsupported or conflicting overrides.
        active_content(node, report);
        if path == CONTENT_TYPES_PART
            && root.has_tag_name((CONTENT_TYPES_NS, "Types"))
            && node.has_tag_name((CONTENT_TYPES_NS, "Override"))
            && node.parent() == Some(root)
        {
            if let Err(risk) = declare(node, inventory, report) {
                report.risks.insert(risk);
            }
        }
        match boundary(node) {
            Ok(Some(protection)) => {
                if report.boundaries.len() >= MAX_BOUNDARIES {
                    return Err(Risk::LimitExceeded);
                }
                if !is_main(node) {
                    report.risks.insert(Risk::UnsupportedProtection);
                }
                report.boundaries.insert(Boundary {
                    part: path.into(),
                    protection,
                });
            }
            Ok(None) => {}
            Err(risk) => {
                report.risks.insert(risk);
            }
        }
    }
    Ok(())
}

fn is_main(node: Node<'_, '_>) -> bool {
    matches!(node.tag_name().namespace(), Some(MAIN_NS | STRICT_NS))
}

fn declare(
    node: Node<'_, '_>,
    inventory: &mut Inventory,
    report: &mut Inspection,
) -> Result<(), Risk> {
    let part = node
        .attribute("PartName")
        .ok_or(Risk::Malformed)?
        .to_ascii_lowercase();
    let part = part.strip_prefix('/').ok_or(Risk::Malformed)?;
    let mime = node
        .attribute("ContentType")
        .ok_or(Risk::Malformed)?
        .to_ascii_lowercase();
    let format = match (part, mime.as_str()) {
        ("xl/workbook.xml", CONTENT_TYPE_WORKBOOK) => Format::Xlsx,
        ("xl/workbook.xml", "application/vnd.ms-excel.sheet.macroenabled.main+xml") => Format::Xlsm,
        ("xl/workbook.bin", "application/vnd.ms-excel.sheet.binary.macroenabled.main") => {
            report.risks.insert(Risk::BinaryWorkbook);
            Format::Xlsb
        }
        ("xl/workbook.xml" | "xl/workbook.bin", _) => return Err(Risk::Malformed),
        _ => return Ok(()),
    };
    if inventory.declared.replace(format).is_some() {
        inventory.declared = None;
        return Err(Risk::ConflictingFormats);
    }
    Ok(())
}

fn active_content(node: Node<'_, '_>, report: &mut Inspection) {
    let name = node.tag_name().name();
    for attr in node.attributes() {
        match attr.name() {
            "ContentType" | "Type" | "Target" | "PartName" => markers(attr.value(), report),
            "TargetMode" if attr.value().eq_ignore_ascii_case("external") => {
                report.risks.insert(Risk::ExternalLink);
            }
            "formula" => formula(attr.value(), report),
            "macro" | "xlm" | "vbProcedure" if !matches!(attr.value(), "false" | "0") => {
                report.risks.insert(if attr.name() == "vbProcedure" {
                    Risk::Vba
                } else {
                    Risk::Xlm
                });
            }
            "visibility" if matches!(attr.value(), "collapse" | "filter") => {
                report.risks.insert(Risk::UnsupportedProtection);
            }
            "protected" | "protection-key" | "structure-protected" | "securityDescriptor" => {
                report.risks.insert(Risk::UnsupportedProtection);
            }
            _ => {}
        }
    }
    let risk = match name {
        "ddeLink" | "ddeItem" | "dde-link" => Risk::Dde,
        "externalReference" | "externalBook" | "externalLink" | "connection" | "queryTable"
        | "webPr" => Risk::ExternalLink,
        "workbookView" if matches!(node.attribute("visibility"), Some("hidden" | "veryHidden")) => {
            Risk::UnsupportedProtection
        }
        "DocSecurity" => Risk::UnsupportedProtection,
        "oleObject" | "oleLink" => Risk::EmbeddedObject,
        "ocx" | "activeX" => Risk::ActiveX,
        "macrosheet" | "macroSheet" | "intlMacrosheet" => Risk::Xlm,
        "script" | "event-listener" => Risk::MacroEnabled,
        "Signature" | "document-signatures" => Risk::DigitalSignature,
        "EncryptedPackage" => Risk::EncryptedPackage,
        "EncryptionInfo" | "encryption-data" => Risk::EncryptionInfo,
        "IRM" | "rightsManagement" => Risk::RightsManagement,
        "protectedRanges" | "protectedRange" => Risk::UnsupportedEditRange,
        "f"
        | "formula"
        | "formula1"
        | "formula2"
        | "definedName"
        | "calculatedColumnFormula"
        | "totalsRowFormula" => {
            let value: String = node
                .children()
                .filter(Node::is_text)
                .filter_map(|child| child.text())
                .collect();
            formula(&value, report);
            return;
        }
        _ => return,
    };
    report.risks.insert(risk);
}

fn formula(value: &str, report: &mut Inspection) {
    let upper = value.to_ascii_uppercase();
    if upper.contains('|') && upper.contains('!') || upper.contains("DDE(") {
        report.risks.insert(Risk::Dde);
    }
    if upper.contains("WEBSERVICE(")
        || upper.contains("RTD(")
        || (upper.contains('[') && upper.contains(']') && upper.contains('!'))
    {
        report.risks.insert(Risk::ExternalLink);
    }
    if ["EXEC(", "CALL(", "REGISTER(", "REGISTER.ID(", "RUN("]
        .iter()
        .any(|token| upper.contains(token))
    {
        report.risks.insert(Risk::Xlm);
    }
}

fn boolean(value: &str) -> Result<bool, Risk> {
    match value {
        "true" | "1" | "on" => Ok(true),
        "false" | "0" | "off" => Ok(false),
        _ => Err(Risk::UnsupportedProtection),
    }
}

fn flag(node: Node<'_, '_>, name: &str) -> Result<bool, Risk> {
    boolean(node.attribute(name).unwrap_or("0"))
}

fn settings(node: Node<'_, '_>) -> Result<Settings, Risk> {
    if node.range().len() > 64 * 1024 {
        return Err(Risk::UnsupportedProtection);
    }
    let mut flags = BTreeMap::new();
    for a in node.attributes() {
        match a.name() {
            "lockStructure"
            | "lockWindows"
            | "lockRevision"
            | "readOnlyRecommended"
            | "sheet"
            | "objects"
            | "scenarios"
            | "formatCells"
            | "formatColumns"
            | "formatRows"
            | "insertColumns"
            | "insertRows"
            | "insertHyperlinks"
            | "deleteColumns"
            | "deleteRows"
            | "selectLockedCells"
            | "sort"
            | "autoFilter"
            | "pivotTables"
            | "selectUnlockedCells" => {
                flags.insert(a.name().into(), boolean(a.value())?);
            }
            _ => {}
        }
    }
    let raw = &node.document().input_text()[node.range()];
    Ok(Settings {
        flags,
        element_sha256: digest(raw.as_bytes()),
    })
}

fn boundary(node: Node<'_, '_>) -> Result<Option<Protection>, Risk> {
    let required = |key: &str| {
        node.attribute(key)
            .filter(|s| !s.is_empty())
            .ok_or(Risk::UnsupportedProtection)
    };
    let number = |key, max| {
        required(key)?
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=max).contains(n))
            .ok_or(Risk::UnsupportedProtection)
    };
    Ok(Some(match node.tag_name().name() {
        "fileSharing" => Protection::FileSharing {
            read_only_recommended: flag(node, "readOnlyRecommended")?,
            settings: settings(node)?,
        },
        "workbookProtection" => Protection::Workbook(settings(node)?),
        "sheetProtection" => Protection::Sheet(settings(node)?),
        "sheet" => match node.attribute("state") {
            None | Some("visible") => return Ok(None),
            Some(state @ ("hidden" | "veryHidden")) => Protection::HiddenSheet {
                name: required("name")?.into(),
                sheet_id: number("sheetId", u32::MAX)?,
                very_hidden: state == "veryHidden",
            },
            _ => return Err(Risk::UnsupportedProtection),
        },
        "row" if flag(node, "hidden")? => Protection::HiddenRow(number("r", CellAddr::MAX_ROW)?),
        "col" if flag(node, "hidden")? => {
            let first = number("min", CellAddr::MAX_COLUMN)?;
            let last = number("max", CellAddr::MAX_COLUMN)?;
            if first > last {
                return Err(Risk::UnsupportedProtection);
            }
            Protection::HiddenColumns { first, last }
        }
        "sheetFormatPr" if flag(node, "zeroHeight")? => Protection::DefaultRowsHidden,
        "definedName" if flag(node, "hidden")? => Protection::HiddenName {
            name: required("name")?.into(),
            local_sheet_id: node
                .attribute("localSheetId")
                .map(str::parse)
                .transpose()
                .map_err(|_| Risk::UnsupportedProtection)?,
        },
        "protectedRange" => Protection::EditRange {
            name: required("name")?.into(),
            sqref: required("sqref")?.into(),
            settings: settings(node)?,
        },
        _ => return Ok(None),
    }))
}
