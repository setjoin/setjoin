//! Synthetic DOCX fixtures for the B01 slice tests. No real documents,
//! credentials, network or database are involved.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};

pub const WML: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
pub const FIXED_ZIP_TIME: (u16, u8, u8, u8, u8, u8) = (2026, 12, 23, 9, 30, 0);

pub fn content_types() -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
<Override PartName=\"/word/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml\"/>\
<Override PartName=\"/word/settings.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml\"/>\
<Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/>\
<Override PartName=\"/docProps/app.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.extended-properties+xml\"/>\
</Types>"
        .to_string()
}

pub fn package_rels() -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>\
<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\"/>\
<Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties\" Target=\"docProps/app.xml\"/>\
</Relationships>"
        .to_string()
}

pub fn document_rels() -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>\
<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings\" Target=\"settings.xml\"/>\
</Relationships>"
        .to_string()
}

pub fn default_rels() -> String {
    document_rels()
}

pub fn styles_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<w:styles xmlns:w=\"{WML}\">\
<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii=\"Calibri\" w:hAnsi=\"Calibri\" w:eastAsia=\"SimSun\"/><w:sz w:val=\"21\"/></w:rPr></w:rPrDefault></w:docDefaults>\
<w:style w:type=\"paragraph\" w:styleId=\"ContractBody\"><w:name w:val=\"Contract Body\"/><w:basedOn w:val=\"Normal\"/></w:style>\
<w:style w:type=\"character\" w:styleId=\"ContractLabel\"><w:name w:val=\"Contract Label\"/></w:style>\
</w:styles>"
    )
}

pub fn settings_xml(extra: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<w:settings xmlns:w=\"{WML}\"><w:zoom w:percent=\"100\"/><w:defaultTabStop w:val=\"420\"/>{extra}</w:settings>"
    )
}

pub fn core_xml() -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmlns:dcterms=\"http://purl.org/dc/terms/\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\
<dc:title>Synthetic B01 Contract</dc:title><dc:creator>Setjoin B01 synthetic fixture</dc:creator><cp:lastModifiedBy>Setjoin B01 synthetic fixture</cp:lastModifiedBy>\
</cp:coreProperties>"
        .to_string()
}

pub fn app_xml() -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\" xmlns:vt=\"http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes\">\
<Application>Synthetic B01 fixture</Application><DocSecurity>0</DocSecurity><ScaleCrop>false</ScaleCrop>\
</Properties>"
        .to_string()
}

/// Package parts without `word/document.xml`; callers add a document or replace
/// a part to build a negative case.
pub fn base_parts() -> Vec<(String, Vec<u8>)> {
    vec![
        (
            "[Content_Types].xml".to_string(),
            content_types().into_bytes(),
        ),
        ("_rels/.rels".to_string(), package_rels().into_bytes()),
        (
            "word/_rels/document.xml.rels".to_string(),
            document_rels().into_bytes(),
        ),
        ("word/styles.xml".to_string(), styles_xml().into_bytes()),
        (
            "word/settings.xml".to_string(),
            settings_xml("").into_bytes(),
        ),
        ("docProps/core.xml".to_string(), core_xml().into_bytes()),
        ("docProps/app.xml".to_string(), app_xml().into_bytes()),
    ]
}

pub fn wrap_document(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<w:document xmlns:w=\"{WML}\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\" xmlns:w14=\"http://schemas.microsoft.com/office/word/2010/wordml\" xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\" mc:Ignorable=\"w14\">\n  <w:body>\n{body}\n  </w:body>\n</w:document>\n"
    )
}

/// A mixed Chinese/English contract body exercising paragraph styles, run
/// styles, leading/trailing spaces, tabs, a soft line break, an empty
/// paragraph and a final section.
pub fn contract_body() -> &'static str {
    r#"    <w:p w14:paraId="1A2B3C4D" w:rsidR="00AA0001">
      <w:pPr><w:pStyle w:val="ContractBody"/><w:jc w:val="both"/><w:spacing w:before="120" w:after="120" w:line="360" w:lineRule="auto"/><w:rPr><w:rFonts w:eastAsia="SimSun"/><w:lang w:eastAsia="zh-CN"/></w:rPr></w:pPr>
      <w:r w:rsidR="00AA0001"><w:rPr><w:rStyle w:val="ContractLabel"/><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:eastAsia="SimSun"/><w:b/><w:color w:val="1F3864"/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr><w:t xml:space="preserve">  甲方（Party A）：星河科技有限公司  </w:t></w:r>
      <w:r><w:rPr><w:i/><w:u w:val="single"/></w:rPr><w:t>Agreement</w:t></w:r>
    </w:p>
    <w:p w14:paraId="1A2B3C4E">
      <w:pPr><w:pStyle w:val="ContractBody"/><w:jc w:val="both"/></w:pPr>
      <w:r><w:rPr><w:lang w:val="en-US" w:eastAsia="zh-CN"/></w:rPr><w:t xml:space="preserve">The parties agree to cooperate on the “星河” project.</w:t></w:r>
    </w:p>
    <w:p w14:paraId="1A2B3C4F">
      <w:r><w:rPr><w:b w:val="0"/></w:rPr><w:t xml:space="preserve">第一段：交付日期为 2027 年 3 月 31 日。</w:t></w:r>
    </w:p>
    <w:p/>
    <w:p>
      <w:r><w:t>English closing paragraph.</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:rPr><w:u w:val="none"/><w:color w:val="AA0000"/></w:rPr><w:t xml:space="preserve">  </w:t><w:tab/><w:t>Indented</w:t><w:br/><w:t xml:space="preserve">next line </w:t></w:r>
    </w:p>
    <w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1800" w:bottom="1440" w:left="1800" w:header="720" w:footer="720" w:gutter="0"/><w:cols w:space="425"/><w:docGrid w:linePitch="312"/></w:sectPr>"#
}

fn zip_time() -> DateTime {
    DateTime::from_date_and_time(
        FIXED_ZIP_TIME.0,
        FIXED_ZIP_TIME.1,
        FIXED_ZIP_TIME.2,
        FIXED_ZIP_TIME.3,
        FIXED_ZIP_TIME.4,
        FIXED_ZIP_TIME.5,
    )
    .expect("fixed valid ZIP timestamp")
}

pub fn build_parts(parts: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let options = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .last_modified_time(zip_time());
        for (name, bytes) in parts {
            writer
                .start_file(name.as_str(), options)
                .expect("start fixture part");
            writer.write_all(bytes).expect("write fixture part");
        }
        writer.finish().expect("finish fixture zip");
    }
    cursor.into_inner()
}

/// Package with the default metadata/style parts and a custom body.
pub fn package_with_body(body: &str) -> Vec<u8> {
    package_with_parts(body, &[])
}

/// Package with default parts and a custom body, then optional add/replace
/// entries. Extra entries can be any bytes (for negative read-only cases).
pub fn package_with_parts(body: &str, overrides: &[(&str, &[u8])]) -> Vec<u8> {
    let mut parts = base_parts();
    parts.push((
        "word/document.xml".to_string(),
        wrap_document(body).into_bytes(),
    ));
    for (name, bytes) in overrides {
        parts.retain(|(existing, _)| existing != name);
        parts.push(((*name).to_string(), bytes.to_vec()));
    }
    build_parts(&parts)
}

/// Package from an explicit part list (no fixture wrapping).
pub fn package_from_parts(parts: &[(String, Vec<u8>)]) -> Vec<u8> {
    build_parts(parts)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Minimal stored-entry ZIP writer used only to create inputs that a normal
/// writer refuses: duplicate names and unsafe names. CRC32 is local so the
/// fixture has no extra dependency.
pub fn raw_stored_zip(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let sized = entries
        .iter()
        .map(|(name, data)| (name.clone(), data.clone(), data.len() as u32))
        .collect::<Vec<_>>();
    raw_stored_zip_with_uncompressed_sizes(&sized)
}

/// Stored-entry ZIP writer that also accepts a declared uncompressed size per
/// entry. Used only to craft forged-size inputs where the header disagrees
/// with the real payload length.
pub fn raw_stored_zip_with_uncompressed_sizes(entries: &[(String, Vec<u8>, u32)]) -> Vec<u8> {
    let date: u16 = ((2026u16 - 1980) << 9) | (12 << 5) | 23;
    let time: u16 = (9 << 11) | (30 << 5);
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data, declared_uncompressed) in entries {
        let name_bytes = name.as_bytes();
        let offset = out.len() as u32;
        let crc = crc32(data);
        let size = data.len() as u32;
        let uncompressed_size = *declared_uncompressed;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&time.to_le_bytes());
        out.extend_from_slice(&date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&uncompressed_size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&time.to_le_bytes());
        central.extend_from_slice(&date.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&uncompressed_size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub fn unzip(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut archive = ZipArchive::new(Cursor::new(bytes)).expect("valid saved ZIP");
    let mut out = BTreeMap::new();
    for index in 0..archive.len() {
        let mut file = archive.by_index(index).expect("read saved entry");
        let name = file.name().expect("saved entry name").into_owned();
        let mut data = Vec::new();
        file.read_to_end(&mut data).expect("read saved entry bytes");
        out.insert(name, data);
    }
    out
}

pub fn document_text(bytes: &[u8]) -> String {
    String::from_utf8(
        unzip(bytes)
            .remove("word/document.xml")
            .expect("document part"),
    )
    .expect("UTF-8 document XML")
}

/// Collapse the run-level text of the supported contract for direct comparison.
pub fn paragraph_texts(document: &setjoin_office_docx::Document) -> Vec<String> {
    document
        .paragraphs()
        .expect("editable document")
        .iter()
        .map(|paragraph| paragraph.text())
        .collect()
}
