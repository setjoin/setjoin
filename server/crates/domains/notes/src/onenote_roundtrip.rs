//! E12 (#1149) in-memory verifier for a decoded OneNote LTSC 2024 projection.
//! Setjoin XML only. Native binary parsing, writing and desktop reopen are unverified.
//! The test fixture illustrates the entire grammar. Containers have ordered children,
//! titles come first, and style tokens are opaque ASCII names separated by spaces.
//! Text preserves whitespace. Only the five predefined XML entities and escaped CR
//! are accepted. Declarations, extensions and unrecognized markup fail closed.
#![forbid(unsafe_code)]

use crate::canonical::{CONTENT_BYTES_MAX, TITLE_MAX};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const MAX_NOTEBOOK_BYTES: usize = 2 << 20;
/// Encoded size including title, markup and escaped text.
pub const MAX_PAGE_BYTES: usize = CONTENT_BYTES_MAX;

/// Caller supplies already authorized attachment bytes keyed by reference ID.
pub type Attachments<'a> = BTreeMap<String, &'a [u8]>;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    UnsupportedNativeOneWrite,
    InvalidUtf8,
    InvalidXml,
    InvalidTitle,
    InvalidTable,
    NotebookTooLarge,
    PageTooLarge,
    DanglingAttachment,
    DigestMismatch,
    RoundTripMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    SetjoinXml,
    NativeOne,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Notebook {
    pub title: String,
    pub sections: Vec<Section>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Section {
    pub title: String,
    pub pages: Vec<Page>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Page {
    pub title: String,
    pub blocks: Vec<Block>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Block {
    Paragraph { style: String, runs: Vec<Run> },
    Checklist { checked: bool, runs: Vec<Run> },
    Table(Vec<Vec<String>>),
    Attachment { id: String, sha256: String },
}

#[derive(Debug, PartialEq, Eq)]
pub struct Run {
    pub style: String,
    pub text: String,
}

/// Import before invoking the edit, then release bytes only after a full
/// semantic comparison against the edited model. A no-op edit verifies fidelity.
pub fn verify_roundtrip(
    source: &[u8],
    attachments: &Attachments<'_>,
    format: Format,
    edit: impl FnOnce(&mut Notebook) -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
    if format == Format::NativeOne {
        return Err(Error::UnsupportedNativeOneWrite);
    }
    let mut book = import_xml(source, attachments)?;
    edit(&mut book)?;
    let output = encode(&book)?;
    if import_xml(output.as_bytes(), attachments)? != book {
        return Err(Error::RoundTripMismatch);
    }
    Ok(output.into_bytes())
}

pub fn import_xml(source: &[u8], attachments: &Attachments<'_>) -> Result<Notebook, Error> {
    if source.len() > MAX_NOTEBOOK_BYTES {
        return Err(Error::NotebookTooLarge);
    }
    let xml = std::str::from_utf8(source).map_err(|_| Error::InvalidUtf8)?;
    if xml.contains(['\u{fffe}', '\u{ffff}'])
        || xml.bytes().any(|b| b < 32 && !matches!(b, b'\t' | b'\n'))
    {
        return Err(Error::InvalidXml);
    }
    let mut reader = Reader(xml);
    let mut digests = BTreeMap::new();
    reader.require("<notebook>")?;
    let title = reader.title()?;
    let mut sections = Vec::new();
    while reader.take("<section>") {
        let title = reader.title()?;
        let mut pages = Vec::new();
        while reader.take("<page>") {
            // Pages cannot nest and literal '<' is forbidden in text and styles.
            // Bound the encoded page before allocating blocks or hashing attachments.
            let end = reader.0.find("</page>").ok_or(Error::InvalidXml)?;
            if end + "<page></page>".len() > MAX_PAGE_BYTES {
                return Err(Error::PageTooLarge);
            }
            let title = reader.title()?;
            let mut blocks = Vec::new();
            while !reader.take("</page>") {
                let block = reader.block()?;
                if let Block::Attachment { id, sha256 } = &block {
                    if id.trim().is_empty() {
                        return Err(Error::DanglingAttachment);
                    }
                    let bytes = attachments.get(id).ok_or(Error::DanglingAttachment)?;
                    let actual = digests
                        .entry(id.clone())
                        .or_insert_with(|| format!("{:x}", Sha256::digest(bytes)));
                    if actual != sha256 {
                        return Err(Error::DigestMismatch);
                    }
                }
                blocks.push(block);
            }

            pages.push(Page { title, blocks });
        }
        reader.require("</section>")?;
        sections.push(Section { title, pages });
    }
    reader.require("</notebook>")?;
    if !reader.0.trim_matches([' ', '\t', '\n']).is_empty() {
        return Err(Error::InvalidXml);
    }
    Ok(Notebook { title, sections })
}

// Fixed depth and exact tokens keep the accepted XML language small.
struct Reader<'a>(&'a str);

impl Reader<'_> {
    fn take(&mut self, token: &str) -> bool {
        if let Some(rest) = self
            .0
            .trim_start_matches([' ', '\t', '\n'])
            .strip_prefix(token)
        {
            self.0 = rest;
            true
        } else {
            false
        }
    }

    fn require(&mut self, token: &str) -> Result<(), Error> {
        self.take(token).then_some(()).ok_or(Error::InvalidXml)
    }

    fn text(&mut self, close: &str) -> Result<String, Error> {
        let end = self.0.find('<').ok_or(Error::InvalidXml)?;
        let mut raw = &self.0[..end];
        self.0 = &self.0[end..];
        self.require(close)?;
        if raw.contains("]]>") {
            return Err(Error::InvalidXml);
        }
        let mut value = String::new();
        while let Some((prefix, entity)) = raw.split_once('&') {
            value.push_str(prefix);
            let (name, rest) = entity.split_once(';').ok_or(Error::InvalidXml)?;
            value.push(match name {
                "lt" => '<',
                "gt" => '>',
                "amp" => '&',
                "quot" => '"',
                "apos" => '\'',
                "#13" => '\r',
                _ => return Err(Error::InvalidXml),
            });
            raw = rest;
        }
        value.push_str(raw);
        Ok(value)
    }

    fn title(&mut self) -> Result<String, Error> {
        self.require("<title>")?;
        let title = self.text("</title>")?;
        if title.trim().is_empty() || title.chars().count() > TITLE_MAX {
            return Err(Error::InvalidTitle);
        }
        Ok(title)
    }

    fn style(&mut self) -> Result<String, Error> {
        let (style, rest) = self.0.split_once("\">").ok_or(Error::InvalidXml)?;
        validate_style(style)?;
        self.0 = rest;
        Ok(style.to_owned())
    }

    fn runs(&mut self) -> Result<Vec<Run>, Error> {
        let mut runs = Vec::new();
        while self.take("<run style=\"") {
            runs.push(Run {
                style: self.style()?,
                text: self.text("</run>")?,
            });
        }
        Ok(runs)
    }

    fn block(&mut self) -> Result<Block, Error> {
        if self.take("<p style=\"") {
            let style = self.style()?;
            let runs = self.runs()?;
            self.require("</p>")?;
            Ok(Block::Paragraph { style, runs })
        } else if self.take("<check checked=\"") {
            let checked = if let Some(rest) = self.0.strip_prefix("true\">") {
                self.0 = rest;
                true
            } else {
                self.0 = self.0.strip_prefix("false\">").ok_or(Error::InvalidXml)?;
                false
            };
            let runs = self.runs()?;
            self.require("</check>")?;
            Ok(Block::Checklist { checked, runs })
        } else if self.take("<table>") {
            let mut rows = Vec::new();
            while self.take("<row>") {
                let mut cells = Vec::new();
                while self.take("<cell>") {
                    cells.push(self.text("</cell>")?);
                }
                self.require("</row>")?;
                if cells.is_empty()
                    || rows
                        .first()
                        .is_some_and(|r: &Vec<String>| r.len() != cells.len())
                {
                    return Err(Error::InvalidTable);
                }
                rows.push(cells);
            }
            self.require("</table>")?;
            if rows.is_empty() {
                return Err(Error::InvalidTable);
            }
            Ok(Block::Table(rows))
        } else {
            self.require("<attachment>")?;
            self.require("<id>")?;
            let id = self.text("</id>")?;
            self.require("<sha256>")?;
            let sha256 = self.text("</sha256>")?;
            self.require("</attachment>")?;
            Ok(Block::Attachment { id, sha256 })
        }
    }
}

fn validate_style(style: &str) -> Result<(), Error> {
    if !style
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_'))
    {
        return Err(Error::InvalidXml);
    }
    Ok(())
}

fn encode(book: &Notebook) -> Result<String, Error> {
    let mut xml = String::from("<notebook>");
    element(&mut xml, "title", &book.title)?;
    for section in &book.sections {
        xml.push_str("<section>");
        element(&mut xml, "title", &section.title)?;
        for page in &section.pages {
            let start = xml.len();
            xml.push_str("<page>");
            element(&mut xml, "title", &page.title)?;
            for block in &page.blocks {
                match block {
                    Block::Paragraph { style, runs } => {
                        styled(&mut xml, "p", style)?;
                        write_runs(&mut xml, runs)?;
                        xml.push_str("</p>");
                    }
                    Block::Checklist { checked, runs } => {
                        xml.push_str(if *checked {
                            "<check checked=\"true\">"
                        } else {
                            "<check checked=\"false\">"
                        });
                        write_runs(&mut xml, runs)?;
                        xml.push_str("</check>");
                    }
                    Block::Table(rows) => {
                        xml.push_str("<table>");
                        for row in rows {
                            if row.is_empty() {
                                return Err(Error::InvalidTable);
                            }
                            xml.push_str("<row>");
                            for cell in row {
                                element(&mut xml, "cell", cell)?;
                            }
                            xml.push_str("</row>");
                        }
                        xml.push_str("</table>");
                    }
                    Block::Attachment { id, sha256 } => {
                        xml.push_str("<attachment>");
                        element(&mut xml, "id", id)?;
                        element(&mut xml, "sha256", sha256)?;
                        xml.push_str("</attachment>");
                    }
                }
                if xml.len() - start > MAX_PAGE_BYTES {
                    return Err(Error::PageTooLarge);
                }
            }
            xml.push_str("</page>");
            if xml.len() - start > MAX_PAGE_BYTES {
                return Err(Error::PageTooLarge);
            }
        }
        xml.push_str("</section>");
    }
    xml.push_str("</notebook>");
    Ok(xml)
}

fn write_runs(xml: &mut String, runs: &[Run]) -> Result<(), Error> {
    for run in runs {
        styled(xml, "run", &run.style)?;
        escape(xml, &run.text)?;
        xml.push_str("</run>");
    }
    Ok(())
}

fn styled(xml: &mut String, tag: &str, style: &str) -> Result<(), Error> {
    validate_style(style)?;
    if style.len() > MAX_PAGE_BYTES {
        return Err(Error::PageTooLarge);
    }
    xml.push('<');
    xml.push_str(tag);
    xml.push_str(" style=\"");
    xml.push_str(style);
    xml.push_str("\">");
    Ok(())
}

fn element(xml: &mut String, tag: &str, value: &str) -> Result<(), Error> {
    xml.push('<');
    xml.push_str(tag);
    xml.push('>');
    escape(xml, value)?;
    xml.push_str("</");
    xml.push_str(tag);
    xml.push('>');
    Ok(())
}

fn escape(xml: &mut String, value: &str) -> Result<(), Error> {
    if value.len() > MAX_PAGE_BYTES {
        return Err(Error::PageTooLarge);
    }
    for ch in value.chars() {
        match ch {
            '&' => xml.push_str("&amp;"),
            '<' => xml.push_str("&lt;"),
            '>' => xml.push_str("&gt;"),
            '\r' => xml.push_str("&#13;"),
            _ => xml.push(ch),
        }
    }
    if xml.len() > MAX_NOTEBOOK_BYTES {
        return Err(Error::NotebookTooLarge);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const XML: &str = concat!(
        "<notebook><title>Notes &amp; plans</title><section><title>Work</title>",
        "<page><title>Week</title>",
        "<p style=\"heading-2\"><run style=\"bold italic\"> A </run><run style=\"underline\">B</run></p>",
        "<check checked=\"false\"><run style=\"\">Open</run></check>",
        "<check checked=\"true\"><run style=\"bold\">Done</run></check>",
        "<table><row><cell>1</cell><cell>2</cell></row><row><cell>3</cell><cell></cell></row></table>",
        "<attachment><id>file</id><sha256>ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad</sha256></attachment>",
        "</page><page><title>Next</title></page></section>",
        "<section><title>Home</title><page><title>Week</title></page></section></notebook>"
    );

    fn files() -> Attachments<'static> {
        BTreeMap::from([("file".into(), b"abc".as_slice())])
    }

    fn verify(input: &[u8]) -> Result<Vec<u8>, Error> {
        verify_roundtrip(input, &files(), Format::SetjoinXml, |_| Ok(()))
    }

    #[test]
    fn unchanged_projection_preserves_all_blocks_and_sibling_order() {
        assert_eq!(verify(XML.as_bytes()).unwrap(), XML.as_bytes());
        let spaced = XML.replace("><page>", ">\n  <page>");
        assert_eq!(verify(spaced.as_bytes()).unwrap(), XML.as_bytes());
    }

    #[test]
    fn edits_preserve_styles_siblings_and_attachment() {
        let output = verify_roundtrip(XML.as_bytes(), &files(), Format::SetjoinXml, |book| {
            let page = &mut book.sections[0].pages[0];
            page.title = "Today".into();
            let Block::Paragraph { runs, .. } = &mut page.blocks[0] else {
                panic!()
            };
            runs[1].text = "<新> &\r\n".into();
            let Block::Table(rows) = &mut page.blocks[3] else {
                panic!()
            };
            rows[1][1] = "4".into();
            Ok(())
        })
        .unwrap();
        let expected = XML
            .replacen("Week", "Today", 1)
            .replace(">B<", ">&lt;新&gt; &amp;&#13;\n<")
            .replace("<cell></cell>", "<cell>4</cell>");
        assert_eq!(output, expected.as_bytes());
    }

    #[test]
    fn checklist_toggle_preserves_neighbor() {
        let output = verify_roundtrip(XML.as_bytes(), &files(), Format::SetjoinXml, |book| {
            let blocks = &mut book.sections[0].pages[0].blocks;
            assert!(matches!(blocks[2], Block::Checklist { checked: true, .. }));
            let Block::Checklist { checked, .. } = &mut blocks[1] else {
                panic!()
            };
            *checked = !*checked;
            Ok(())
        })
        .unwrap();
        assert_eq!(output, XML.replace("false", "true").as_bytes());
    }

    #[test]
    fn attachment_integrity_checked_before_and_after_edit() {
        assert_eq!(
            verify(XML.replace(">file<", ">missing<").as_bytes()),
            Err(Error::DanglingAttachment)
        );
        assert_eq!(
            verify(XML.replace("ba7816", "aa7816").as_bytes()),
            Err(Error::DigestMismatch)
        );
        let changed = BTreeMap::from([("file".into(), b"abd".as_slice())]);
        assert_eq!(
            verify_roundtrip(XML.as_bytes(), &changed, Format::SetjoinXml, |_| panic!()),
            Err(Error::DigestMismatch)
        );
        let result = verify_roundtrip(XML.as_bytes(), &files(), Format::SetjoinXml, |book| {
            let Block::Attachment { sha256, .. } = &mut book.sections[0].pages[0].blocks[4] else {
                panic!()
            };
            sha256.clear();
            Ok(())
        });
        assert_eq!(result, Err(Error::DigestMismatch));
    }

    #[test]
    fn rejects_bad_encoding_markup_and_unclosed_containers() {
        assert_eq!(verify(&[0xff]), Err(Error::InvalidUtf8));
        for close in [
            "</run>",
            "</p>",
            "</check>",
            "</cell>",
            "</row>",
            "</table>",
            "</attachment>",
            "</page>",
            "</section>",
            "</notebook>",
        ] {
            assert!(
                verify(XML.replacen(close, "", 1).as_bytes()).is_err(),
                "{close}"
            );
        }
        for bad in ["&bogus;", "&#0;", "&", "]]>", "\0", "<x/>", "<!DOCTYPE x>"] {
            assert_eq!(
                verify(XML.replace("Open", bad).as_bytes()),
                Err(Error::InvalidXml)
            );
        }
        assert!(verify(XML.replace("false", "0").as_bytes()).is_err());
        assert!(verify(XML.replace("<cell>1</cell>", "").as_bytes()).is_err());
        assert!(verify(XML.repeat(2).as_bytes()).is_err());
    }

    #[test]
    fn limits_apply_to_import_and_escaped_edits() {
        let page_size =
            XML.find("</page>").unwrap() + "</page>".len() - XML.find("<page>").unwrap();
        let exact = XML.replace("Open", &"x".repeat(MAX_PAGE_BYTES - page_size + 4));
        assert!(verify(exact.as_bytes()).is_ok());
        assert_eq!(
            verify(exact.replace("Done", "Done!").as_bytes()),
            Err(Error::PageTooLarge)
        );
        let result = verify_roundtrip(XML.as_bytes(), &files(), Format::SetjoinXml, |book| {
            book.sections[0].pages[0]
                .blocks
                .push(Block::Table(vec![vec!["&".repeat(MAX_PAGE_BYTES / 4)]]));
            Ok(())
        });
        assert_eq!(result, Err(Error::PageTooLarge));
        assert_eq!(
            verify(&vec![0; MAX_NOTEBOOK_BYTES + 1]),
            Err(Error::NotebookTooLarge)
        );
    }

    #[test]
    fn edited_content_cannot_inject_markup_or_invalid_characters() {
        for (style, text) in [("bold\" extra=\"x", "text"), ("bold", "\0")] {
            let result = verify_roundtrip(XML.as_bytes(), &files(), Format::SetjoinXml, |book| {
                book.sections[0].pages[0].blocks.push(Block::Paragraph {
                    style: style.into(),
                    runs: vec![Run {
                        style: String::new(),
                        text: text.into(),
                    }],
                });
                Ok(())
            });
            assert_eq!(result, Err(Error::InvalidXml));
        }
    }

    #[test]
    fn native_write_is_unsupported_before_edit() {
        assert_eq!(
            verify_roundtrip(XML.as_bytes(), &files(), Format::NativeOne, |_| panic!()),
            Err(Error::UnsupportedNativeOneWrite)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256, max_shrink_iters: 1024, failure_persistence: None,
            rng_seed: RngSeed::Fixed(1149), ..ProptestConfig::default()
        })]
        #[test]
        fn accepted_cell_text_is_stable(value in ".{0,100}") {
            let input = XML.replace("<cell>1</cell>", &format!("<cell>{value}</cell>"));
            if let Ok(output) = verify(input.as_bytes()) {
                prop_assert_eq!(verify(&output), Ok(output));
            }
        }
    }
}
