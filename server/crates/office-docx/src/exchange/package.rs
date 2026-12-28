//! Two passes: inspect the directory before reading any payload, then inspect
//! metadata before considering the body. Never open encrypted ZIP entries.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use roxmltree::{Document, Node, ParsingOptions};
use zip::ZipArchive;

use super::{text, ExchangeError, Finding, Format, Inspection, Limits, MAX_DEPTH};
use crate::package::{
    declared_entry_count, is_false_value, validate_entry_name, DOCUMENT_PART, SETTINGS_PART, WML_NS,
};

const ODT: &[u8] = b"application/vnd.oasis.opendocument.text";
const MANIFEST: &str = "meta-inf/manifest.xml";
const CONTENT: &str = "content.xml";

type Archive<'a> = ZipArchive<Cursor<&'a [u8]>>;

fn read(archive: &mut Archive<'_>, index: usize, limit: usize) -> Result<Vec<u8>, ExchangeError> {
    let file = archive
        .by_index(index)
        .map_err(|_| ExchangeError::InvalidPackage)?;
    let size = file.size();
    if size > limit as u64 {
        return Err(ExchangeError::LimitExceeded);
    }
    // The declared aggregate is bounded separately. Require exact sizes so
    // forged declarations cannot spend the same budget on subsequent reads.
    let mut buf = Vec::new();
    file.take(size + 1)
        .read_to_end(&mut buf)
        .map_err(|_| ExchangeError::InvalidPackage)?;
    if buf.len() as u64 != size {
        return Err(ExchangeError::InvalidPackage);
    }
    Ok(buf)
}

fn markers(value: &str, info: &mut Inspection) {
    for (marker, finding) in [
        ("_xmlsignatures", Finding::Signature),
        ("digital-signature", Finding::Signature),
        ("signatures.xml", Finding::Signature),
        ("vbaprojectsignature", Finding::Signature),
        ("macroenabled", Finding::MacroEnabled),
        ("vbaproject", Finding::Vba),
        ("vbadata", Finding::Vba),
        ("activex", Finding::ActiveX),
        ("oleobject", Finding::EmbeddedObject),
        ("embeddings/", Finding::EmbeddedObject),
        ("attachedtemplate", Finding::ExternalTemplate),
        ("drmencrypteddataspace", Finding::RightsManaged),
        ("encryptedpackage", Finding::Encrypted),
        ("encryptioninfo", Finding::Encrypted),
    ] {
        if value.contains(marker) {
            info.findings.insert(finding);
        }
    }
}

pub(super) fn inspect(
    bytes: &[u8],
    limits: &Limits,
    info: &mut Inspection,
) -> Result<Format, ExchangeError> {
    if declared_entry_count(bytes).is_some_and(|n| n > limits.max_entries) {
        return Err(ExchangeError::LimitExceeded);
    }
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|_| ExchangeError::InvalidPackage)?;
    if archive.has_duplicate_names() || archive.len() > limits.max_entries {
        return Err(ExchangeError::InvalidPackage);
    }

    let mut parts = BTreeMap::new();
    let mut remaining = limits.max_total_uncompressed_bytes as u64;
    for index in 0..archive.len() {
        let file = archive
            .by_index_raw(index)
            .map_err(|_| ExchangeError::InvalidPackage)?;
        let name = file.name().map_err(|_| ExchangeError::InvalidPackage)?;
        validate_entry_name(&name).map_err(|_| ExchangeError::InvalidPackage)?;
        let name = name.to_ascii_lowercase();
        if name.contains(['%', ':']) || parts.insert(name.clone(), index).is_some() {
            return Err(ExchangeError::InvalidPackage);
        }
        remaining = remaining
            .checked_sub(file.size())
            .ok_or(ExchangeError::LimitExceeded)?;
        if file.encrypted() {
            info.findings.insert(Finding::Encrypted);
        }
        if name.starts_with("basic/") || name.starts_with("scripts/") {
            info.findings.insert(Finding::Script);
        }
        markers(&name, info);
    }
    if info.findings.contains(&Finding::RightsManaged) {
        return Ok(Format::RightsManaged);
    }
    if info.findings.contains(&Finding::Encrypted) {
        return Ok(Format::EncryptedPackage);
    }
    let odt = parts.contains_key("mimetype");
    if let Some(&index) = parts.get("mimetype") {
        if read(&mut archive, index, 128)? != ODT || parts.contains_key(DOCUMENT_PART) {
            return Err(ExchangeError::UnknownFormat);
        }
    } else if !parts.contains_key(DOCUMENT_PART) {
        return Err(ExchangeError::UnknownFormat);
    }

    // Encrypted ODT payloads are opaque even when ZIP encryption is off.
    if let Some(index) = parts.remove(MANIFEST).filter(|_| odt) {
        let data = read(&mut archive, index, limits.max_document_xml_bytes)?;
        inspect_xml(&data, info, false)?;
        if info.findings.contains(&Finding::Encrypted) {
            return Ok(Format::Odt);
        }
    }
    let body = if odt { CONTENT } else { DOCUMENT_PART };
    let main = parts.remove(body).ok_or(ExchangeError::InvalidPackage)?;
    for (name, index) in parts {
        if (name.ends_with(".xml") || name.ends_with(".rels"))
            && !name.contains("_xmlsignatures")
            && !name.ends_with("signatures.xml")
        {
            let data = read(&mut archive, index, limits.max_document_xml_bytes)?;
            inspect_xml(&data, info, !odt && name == SETTINGS_PART)?;
        }
    }
    let data = read(&mut archive, main, limits.max_document_xml_bytes)?;
    let document = inspect_xml(&data, info, false)?;
    if odt {
        if info.findings.is_empty() {
            text::odt(&document, info)?;
        }
        Ok(Format::Odt)
    } else if info.findings.contains(&Finding::MacroEnabled)
        || info.findings.contains(&Finding::Vba)
    {
        Ok(Format::Docm)
    } else {
        Ok(Format::Docx)
    }
}

fn inspect_xml<'a>(
    data: &'a [u8],
    info: &mut Inspection,
    word_settings: bool,
) -> Result<Document<'a>, ExchangeError> {
    let xml = std::str::from_utf8(data).map_err(|_| ExchangeError::InvalidXml)?;
    // Bound namespace expansion and per-element attribute comparisons before
    // constructing the tree. The XML reader itself is iterative.
    if xml.matches("xmlns").count() > 256 || xml.split('<').any(|s| s.matches('=').count() > 256) {
        return Err(ExchangeError::LimitExceeded);
    }
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: 100_000,
        ..Default::default()
    };
    let doc = Document::parse_with_options(xml, options).map_err(|_| ExchangeError::InvalidXml)?;
    let root = doc.root_element();
    let word_settings = word_settings && root.has_tag_name((WML_NS, "settings"));
    let mut instructions = String::new();
    for node in doc.descendants().filter(Node::is_element) {
        if node.ancestors().nth(MAX_DEPTH + 1).is_some() {
            return Err(ExchangeError::LimitExceeded);
        }
        let name = node.tag_name().name().to_ascii_lowercase();
        match name.as_str() {
            "rfonts" | "font" | "font-face" => info.fonts = true,
            "fldsimple" | "fldchar" | "instrtext" | "delinstrtext" | "field" | "variable-get"
            | "variable-set" | "page-number" | "user-field-get" => {
                info.fields = true;
                if name.ends_with("instrtext") {
                    for child in node.children().filter(Node::is_text) {
                        instructions.push_str(child.text().unwrap_or_default());
                    }
                }
            }
            "date" | "time" if node.tag_name().namespace() == Some(text::TEXT) => {
                info.fields = true
            }
            "sdt" | "content-control" => info.controls = true,
            "template" if node.attributes().any(|a| a.name() == "href") => {
                info.findings.insert(Finding::ExternalTemplate);
            }
            "documentprotection" | "writeprotection" | "readonlyrecommended" => {
                // Only honor an explicit opt-out where the editor reads this setting.
                let disabled = word_settings
                    && node.parent() == Some(root)
                    && node.has_tag_name((WML_NS, "documentProtection"))
                    && node
                        .attribute((WML_NS, "enforcement"))
                        .is_some_and(is_false_value);
                if !disabled {
                    info.findings.insert(Finding::EditingRestriction);
                }
            }
            "signature" | "document-signatures" => {
                info.findings.insert(Finding::Signature);
            }
            "encryption-data" | "encrypteddata" => {
                info.findings.insert(Finding::Encrypted);
            }
            "script" | "event-listener" => {
                info.findings.insert(Finding::Script);
            }
            "control" => {
                info.findings.insert(Finding::ActiveX);
            }
            "dde" | "ddeauto" | "dde-connection" | "dde-source" => {
                info.findings.insert(Finding::Dde);
            }
            _ => markers(&name, info),
        }
        for attr in node.attributes() {
            let value = attr.value().to_ascii_lowercase();
            match attr.name().to_ascii_lowercase().as_str() {
                "instr" => instructions.push_str(&value),
                "type" | "target" | "contenttype" | "partname" => markers(&value, info),
                "targetmode" if value == "external" => {
                    info.findings.insert(Finding::ExternalLink);
                }
                "protected" | "protection-key" => {
                    info.findings.insert(Finding::EditingRestriction);
                }
                "font-name" | "font-family" => info.fonts = true,
                _ => {}
            }
        }
    }
    // A Word field instruction may span runs, including entity references.
    instructions.retain(|c| !c.is_whitespace());
    if instructions.to_ascii_lowercase().contains("dde") {
        info.findings.insert(Finding::Dde);
    }
    if info.fields || info.controls {
        info.findings.insert(Finding::UnsupportedStructure);
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use zip::{write::SimpleFileOptions, ZipWriter};

    use super::*;
    use crate::exchange::{plan, Disposition, Output, Policy};

    #[test]
    fn disabled_document_protection_allows_exact_exchange() {
        let base = text::to_docx(&["Draft".into()]).unwrap().save().unwrap();
        for value in ["0", "false", "off"] {
            let mut zip = ZipWriter::new_append(Cursor::new(base.clone())).unwrap();
            zip.start_file(SETTINGS_PART, SimpleFileOptions::default())
                .unwrap();
            write!(
                zip,
                r#"<w:settings xmlns:w="{WML_NS}"><w:documentProtection w:edit="readOnly" w:enforcement="{value}"/></w:settings>"#
            )
            .unwrap();
            let bytes = zip.finish().unwrap().into_inner();
            let action = plan(&bytes).unwrap();
            assert_eq!(
                action.preview().policy(Disposition::Import),
                Policy::ExactDocx
            );
            let (receipt, output) = action.execute(Disposition::ConvertToCopy).unwrap();
            assert_eq!(receipt.applied, Policy::ExactDocx);
            assert!(matches!(output, Output::Converted(copy) if copy == bytes));
        }
    }

    #[test]
    fn ambiguous_or_independent_restrictions_still_block_exchange() {
        for marker in [
            "<w:documentProtection/>",
            "<w:documentProtection w:enforcement='1'/>",
            "<w:documentProtection w:enforcement='unknown'/>",
            "<w:documentProtection enforcement='0'/>",
            "<documentProtection w:enforcement='0'/>",
            "<other><w:documentProtection w:enforcement='0'/></other>",
            "<w:documentProtection w:enforcement='0'/><w:writeProtection/>",
        ] {
            let xml = format!(r#"<w:settings xmlns:w="{WML_NS}">{marker}</w:settings>"#);
            let mut info = Inspection::default();
            inspect_xml(xml.as_bytes(), &mut info, true).unwrap();
            assert!(
                info.findings.contains(&Finding::EditingRestriction),
                "{marker}"
            );
        }
    }
}
