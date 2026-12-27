//! Bounded in-memory package inventory. Never resolve relationship targets.

use std::collections::BTreeSet;
use std::io::{Cursor, Read};

use zip::ZipArchive;

use super::{digest, xml, Format, Inspection, Risk};
use crate::xlsx::{WORKBOOK_PART, WORKBOOK_RELS_PART};

const MAX_ENTRIES: usize = 512;
const MAX_PART: usize = 8 * 1024 * 1024;
const MAX_TOTAL: usize = 32 * 1024 * 1024;
const BINARY_PART: &str = "xl/workbook.bin";
const ODS_MIME: &[u8] = b"application/vnd.oasis.opendocument.spreadsheet";

#[derive(Default)]
pub(super) struct Inventory {
    pub declared: Option<Format>,
    pub workbook: bool,
    pub main_target: Option<String>,
    pub spreadsheet: bool,
    pub ods: bool,
    pub nodes: u32,
}

impl Inventory {
    fn finish(self, report: &mut Inspection) {
        let xml = report.parts.contains_key(WORKBOOK_PART);
        let binary = report.parts.contains_key(BINARY_PART);
        let encrypted = report.risks.contains(&Risk::EncryptedEntry)
            || report.risks.contains(&Risk::EncryptedPackage)
            || report.risks.contains(&Risk::EncryptionInfo)
            || report.risks.contains(&Risk::RightsManagement);
        if [xml, binary, self.ods].into_iter().filter(|v| *v).count() > 1
            || (self.ods && self.declared.is_some())
        {
            report.risks.insert(Risk::ConflictingFormats);
            return;
        }
        if self.ods {
            report.risks.insert(Risk::OpenDocument);
        }
        if xml || binary {
            let expected = if xml { WORKBOOK_PART } else { BINARY_PART };
            if self.main_target.as_deref() != Some(expected)
                || (xml && !report.parts.contains_key(WORKBOOK_RELS_PART))
            {
                report.risks.insert(Risk::Malformed);
            }
        }
        report.format = match self.declared {
            Some(Format::Xlsx) if self.workbook => Format::Xlsx,
            Some(Format::Xlsm) if self.workbook => Format::Xlsm,
            Some(Format::Xlsb) if binary => Format::Xlsb,
            None if self.ods && self.spreadsheet => Format::Ods,
            None if encrypted => Format::Encrypted,
            _ => {
                report.risks.insert(Risk::Malformed);
                Format::Unknown
            }
        };
    }
}

pub(super) fn markers(value: &str, report: &mut Inspection) {
    let lower = value.to_ascii_lowercase();
    let s = lower.as_str();
    for (needle, risk) in [
        ("vbaproject", Risk::Vba),
        ("macroenabled", Risk::MacroEnabled),
        ("macrosheet", Risk::Xlm),
        ("activex", Risk::ActiveX),
        ("externallink", Risk::ExternalLink),
        ("xl/connections.xml", Risk::ExternalLink),
        ("_xmlsignatures/", Risk::DigitalSignature),
        ("digital-signature", Risk::DigitalSignature),
        ("digitalsignature", Risk::DigitalSignature),
        ("vbaprojectsignature", Risk::DigitalSignature),
        ("documentsignatures.xml", Risk::DigitalSignature),
        ("macrosignatures.xml", Risk::DigitalSignature),
        ("encryptedpackage", Risk::EncryptedPackage),
        ("encryptioninfo", Risk::EncryptionInfo),
        ("drmtransform", Risk::RightsManagement),
        ("drmencrypted", Risk::RightsManagement),
        ("drmcontent", Risk::RightsManagement),
        ("drmdataspace", Risk::RightsManagement),
        ("rightsmanagement", Risk::RightsManagement),
        ("oleobject", Risk::EmbeddedObject),
        ("embeddings/", Risk::EmbeddedObject),
    ] {
        if s.contains(needle) {
            report.risks.insert(risk);
        }
    }
    if matches!(s, "irm" | "drm")
        || s.starts_with("irm/")
        || s.ends_with("/irm")
        || s.ends_with("/irm.xml")
    {
        report.risks.insert(Risk::RightsManagement);
    }
}

pub(super) fn scan(bytes: &[u8], report: &mut Inspection) -> Result<(), Risk> {
    // Cap physical directory records before ZipArchive indexes the directory,
    // including duplicate names. A coincidental excess also fails closed.
    if bytes
        .split(|b| *b == b'P')
        .filter(|rest| rest.starts_with(b"K\x01\x02"))
        .nth(MAX_ENTRIES)
        .is_some()
    {
        return Err(Risk::LimitExceeded);
    }
    let mut zip = ZipArchive::new(Cursor::new(bytes)).map_err(|_| Risk::Malformed)?;
    if zip.offset() != 0 {
        return Err(Risk::Malformed);
    }
    zip.validate_header_consistency()
        .map_err(|_| Risk::Malformed)?;
    let mut remaining = MAX_TOTAL;
    let mut names = BTreeSet::new();
    let mut inventory = Inventory::default();
    for index in 0..zip.len() {
        let raw = zip.by_index_raw(index).map_err(|_| Risk::Malformed)?;
        let path = raw.name().map_err(|_| Risk::Malformed)?.into_owned();
        let lower = path.to_ascii_lowercase();
        if path.len() > 256
            || path.contains(['\\', ':', '%'])
            || path.chars().any(char::is_control)
            || path
                .strip_suffix('/')
                .unwrap_or(&path)
                .split('/')
                .any(|s| matches!(s, "" | "." | ".."))
            || !names.insert(lower.clone())
        {
            return Err(Risk::Malformed);
        }
        markers(&path, report);
        if raw.encrypted() {
            report.risks.insert(Risk::EncryptedEntry);
            continue;
        }
        let size = raw.size();
        drop(raw);
        if size > remaining.min(MAX_PART) as u64 {
            return Err(Risk::LimitExceeded);
        }
        let mut data = Vec::new();
        zip.by_index(index)
            .map_err(|_| Risk::Malformed)?
            .take(size + 1)
            .read_to_end(&mut data)
            .map_err(|_| Risk::Malformed)?;
        if data.len() as u64 != size {
            return Err(Risk::Malformed);
        }
        remaining -= data.len();
        report.parts.insert(path.clone(), digest(&data));
        match path.as_str() {
            "mimetype" if data == ODS_MIME => inventory.ods = true,
            BINARY_PART => {
                report.risks.insert(Risk::BinaryWorkbook);
                if data.is_empty() {
                    report.risks.insert(Risk::Malformed);
                }
            }
            _ if lower.ends_with(".xml") || lower.ends_with(".rels") => {
                if let Err(risk) = xml::scan(&path, &data, &mut inventory, report) {
                    report.risks.insert(risk);
                    if risk == Risk::LimitExceeded {
                        return Err(risk);
                    }
                }
            }
            _ if !path.ends_with('/') || !data.is_empty() => {
                report.risks.insert(Risk::OpaquePart);
            }
            _ => {}
        }
    }
    inventory.finish(report);
    Ok(())
}
