//! Minimal, deterministic OPC package containing synthetic text only.
use std::io::{Cursor, Write};
use zip::{write::SimpleFileOptions, DateTime, ZipWriter};

pub const BODY: &str = r#"<w:p><w:r><w:rPr><w:b/></w:rPr><w:t>original</w:t></w:r></w:p><w:p><w:r><w:t>untouched</w:t></w:r></w:p>"#;
pub const MIME: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
pub const WML: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";

pub fn package(body: &str, extra: Option<(&str, &str)>) -> Vec<u8> {
    let document = format!(r#"<w:document xmlns:w="{WML}"><w:body>{body}</w:body></w:document>"#);
    package_xml(&document, extra)
}

pub fn package_xml(document: &str, extra: Option<(&str, &str)>) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default()
        .last_modified_time(DateTime::from_date_and_time(2024, 6, 15, 12, 0, 0).unwrap());
    let types = format!(
        r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
        <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
        <Default Extension="xml" ContentType="application/xml"/>
        <Override PartName="/word/document.xml" ContentType="{MIME}.main+xml"/></Types>"#
    );
    let rels = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
        <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
        </Relationships>"#;
    for (part, xml) in [
        ("[Content_Types].xml", types.as_str()),
        ("_rels/.rels", rels),
        ("word/document.xml", document),
    ]
    .into_iter()
    .chain(extra)
    {
        zip.start_file(part, options).unwrap();
        zip.write_all(xml.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}
