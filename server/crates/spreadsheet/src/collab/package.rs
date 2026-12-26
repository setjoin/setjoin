//! Canonical annotation parts. Only admit XML we can reproduce without loss.
use std::collections::{BTreeMap, BTreeSet};

use super::{
    limit, Annotations, Budget, LegacyNote, Message, ThreadedComment, MAX_NOTES, MAX_REPLIES,
    MAX_THREADS,
};
use crate::xml::{escape_attr, escape_text, MAIN_NS};
use crate::{CellAddr, Error, Result, Sheet, Workbook};

mod decode;
pub(crate) use decode::read;

const NS: &str = "http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments";
const MAX_PART: usize = 4 * 1024 * 1024;
const MAX_TOTAL: usize = 16 * 1024 * 1024;
pub(crate) const DRAWING: &str = r#"<legacyDrawing r:id="sjNotesDrawing"/>"#;

#[derive(Clone, Copy)]
enum Part {
    People,
    Threads(u32),
    Notes(u32),
    Drawing(u32),
}

impl Part {
    fn path(self) -> String {
        match self {
            Self::People => "xl/persons/person.xml".into(),
            Self::Threads(id) => format!("xl/threadedComments/threadedComment{id}.xml"),
            Self::Notes(id) => format!("xl/comments{id}.xml"),
            Self::Drawing(id) => format!("xl/drawings/vmlDrawing{id}.vml"),
        }
    }

    fn rel(self) -> &'static str {
        match self {
            Self::People => "http://schemas.microsoft.com/office/2017/10/relationships/person",
            Self::Threads(_) => {
                "http://schemas.microsoft.com/office/2017/10/relationships/threadedComment"
            }
            Self::Notes(_) => {
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments"
            }
            Self::Drawing(_) => {
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships/vmlDrawing"
            }
        }
    }

    fn id(self) -> &'static str {
        match self {
            Self::People => "sjPeople",
            Self::Threads(_) => "sjThreads",
            Self::Notes(_) => "sjNotes",
            Self::Drawing(_) => "sjNotesDrawing",
        }
    }

    fn mime(self) -> &'static str {
        match self {
            Self::People => "application/vnd.ms-excel.person+xml",
            Self::Threads(_) => "application/vnd.ms-excel.threadedcomments+xml",
            Self::Notes(_) => {
                "application/vnd.openxmlformats-officedocument.spreadsheetml.comments+xml"
            }
            Self::Drawing(_) => "application/vnd.openxmlformats-officedocument.vmlDrawing",
        }
    }

    fn link(self) -> String {
        let prefix = if matches!(self, Self::People) {
            ""
        } else {
            "../"
        };
        let path = self.path();
        let target = path.trim_start_matches("xl/");
        format!(
            r#"<Relationship Id="{}" Type="{}" Target="{prefix}{target}"/>"#,
            self.id(),
            self.rel()
        )
    }
}

fn sheet_parts(id: u32) -> [Part; 3] {
    [Part::Threads(id), Part::Notes(id), Part::Drawing(id)]
}

fn active(sheet: &Sheet) -> impl Iterator<Item = Part> + '_ {
    sheet_parts(sheet.sheet_id())
        .into_iter()
        .filter(|part| match part {
            Part::Threads(_) => !sheet.threaded_comments().is_empty(),
            _ => !sheet.legacy_notes().is_empty(),
        })
}

fn has_threads(book: &Workbook) -> bool {
    book.sheets()
        .iter()
        .any(|s| !s.threaded_comments().is_empty())
}

pub(crate) fn content_types(book: &Workbook) -> String {
    book.sheets()
        .iter()
        .flat_map(active)
        .chain(has_threads(book).then_some(Part::People))
        .map(|part| {
            format!(
                r#"<Override PartName="/{}" ContentType="{}"/>"#,
                part.path(),
                part.mime()
            )
        })
        .collect()
}

pub(crate) fn workbook_link(book: &Workbook, used: &BTreeSet<String>) -> Result<String> {
    if !has_threads(book) {
        return Ok(String::new());
    }
    if used.contains(Part::People.id()) {
        return Err(Error::Conflict(
            "person relationship ID already used".into(),
        ));
    }
    Ok(Part::People.link())
}

pub(crate) fn sheet_links(book: &Workbook, sheet: &Sheet, index: usize) -> Result<String> {
    let mut xml = String::new();
    for part in active(sheet) {
        if book
            .tables()
            .iter()
            .any(|t| t.sheet_index == index && t.rel_id == part.id())
        {
            return Err(Error::Conflict(
                "annotation relationship ID already used".into(),
            ));
        }
        xml.push_str(&part.link());
    }
    Ok(xml)
}

pub(crate) fn is_people(id: &str, kind: &str, path: &str) -> bool {
    id == Part::People.id() && kind == Part::People.rel() && path == Part::People.path()
}

pub(crate) fn is_annotation(sheet: u32, id: &str, kind: &str, path: &str) -> bool {
    sheet_parts(sheet)
        .iter()
        .any(|p| p.id() == id && p.rel() == kind && p.path() == path)
}

pub(crate) fn has_drawing(links: &BTreeSet<String>, sheet: u32) -> bool {
    links.contains(&Part::Drawing(sheet).path())
}

fn guid(sheet: u32, index: usize) -> String {
    format!("{{{sheet:08X}-0000-4000-8000-{index:012X}}}")
}

fn threads(sheet: &Sheet, people: &mut BTreeMap<String, String>) -> String {
    let mut xml = format!(r#"<ThreadedComments xmlns="{NS}">"#);
    let mut index = 0;
    for (at, thread) in sheet.threaded_comments() {
        let root = guid(sheet.sheet_id(), index);
        for (offset, msg) in std::iter::once(&thread.root)
            .chain(&thread.replies)
            .enumerate()
        {
            let next = people.len();
            let person = people
                .entry(msg.author.clone())
                .or_insert_with(|| guid(0, next));
            let state = if offset == 0 {
                format!(r#"done="{}""#, u8::from(thread.resolved))
            } else {
                format!(r#"parentId="{root}""#)
            };
            xml.push_str(&format!(r#"<threadedComment ref="{at}" dT="{}T00:00:00Z" personId="{person}" id="{}" {state}><text>{}</text></threadedComment>"#,
                msg.timestamp, guid(sheet.sheet_id(), index), escape_text(&msg.text)));
            index += 1;
        }
    }
    xml.push_str("</ThreadedComments>");
    xml
}

fn notes(sheet: &Sheet) -> String {
    let mut xml = format!(
        r#"<comments xmlns="{MAIN_NS}" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:sj="urn:setjoin:notes:1" mc:Ignorable="sj"><authors>"#
    );
    let mut authors = BTreeMap::new();
    let mut body = String::new();
    for (at, note) in sheet.legacy_notes() {
        let msg = &note.body;
        let next = authors.len();
        let author = authors.entry(&msg.author).or_insert_with(|| {
            xml.push_str(&format!("<author>{}</author>", escape_text(&msg.author)));
            next
        });
        body.push_str(&format!(r#"<comment ref="{at}" authorId="{author}" sj:date="{}"><text><t xml:space="preserve">{}</t></text></comment>"#, msg.timestamp, escape_text(&msg.text)));
    }
    format!("{xml}</authors><commentList>{body}</commentList></comments>")
}

fn drawing(sheet: &Sheet) -> String {
    let mut xml = String::from(
        r##"<xml xmlns:v="urn:schemas-microsoft-com:vml" xmlns:x="urn:schemas-microsoft-com:office:excel" xmlns:o="urn:schemas-microsoft-com:office:office"><v:shapetype id="_x0000_t202" coordsize="21600,21600" o:spt="202" path="m,l,21600r21600,l21600,xe"/>"##,
    );
    for (index, at) in sheet.legacy_notes().keys().enumerate() {
        xml.push_str(&format!(r##"<v:shape id="_x0000_s{}" type="#_x0000_t202" style="position:absolute;width:108pt;height:60pt;visibility:hidden"><v:textbox/><x:ClientData ObjectType="Note"><x:MoveWithCells/><x:SizeWithCells/><x:Row>{}</x:Row><x:Column>{}</x:Column></x:ClientData></v:shape>"##,
            1025 + index, at.row() - 1, at.column() - 1));
    }
    xml.push_str("</xml>");
    xml
}

pub(crate) fn write(book: &Workbook, entries: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
    let mut people = BTreeMap::new();
    let mut total = 0;
    let mut add = |part: Part, xml: String| -> Result<()> {
        total += xml.len();
        limit(xml.len() > MAX_PART || total > MAX_TOTAL, "XML bytes")?;
        entries.push((part.path(), xml.into_bytes()));
        Ok(())
    };
    for sheet in book.sheets() {
        let id = sheet.sheet_id();
        if !sheet.threaded_comments().is_empty() {
            add(Part::Threads(id), threads(sheet, &mut people))?;
        }
        if !sheet.legacy_notes().is_empty() {
            add(Part::Notes(id), notes(sheet))?;
            add(Part::Drawing(id), drawing(sheet))?;
        }
    }
    if !people.is_empty() {
        let mut xml = format!(r#"<personList xmlns="{NS}">"#);
        for (author, id) in people {
            xml.push_str(&format!(
                r#"<person displayName="{}" id="{id}"/>"#,
                escape_attr(&author)
            ));
        }
        xml.push_str("</personList>");
        add(Part::People, xml)?;
    }
    Ok(())
}
