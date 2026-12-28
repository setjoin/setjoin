use roxmltree::{Document, Node};
use std::collections::BTreeMap;

use super::opc::{put, Parts, SOURCES};
use super::xml::{append, check_text, escaped, parse, patch, replace_contents, MAX_ITEMS};
use super::{ReferenceError as Error, Result};

const B: &str = "http://schemas.openxmlformats.org/officeDocument/2006/bibliography";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CitationStyle {
    #[default]
    Apa,
    Mla,
    Ieee,
}

impl CitationStyle {
    fn name(self) -> &'static str {
        match self {
            Self::Apa => "APA",
            Self::Mla => "MLA",
            Self::Ieee => "IEEE",
        }
    }

    fn read(root: Node<'_, '_>) -> Result<Self> {
        let Some(value) = root
            .attribute("StyleName")
            .or_else(|| root.attribute("SelectedStyle"))
        else {
            return Ok(Self::default());
        };
        let upper = value.trim_start_matches(['\\', '/']).to_ascii_uppercase();
        for style in [Self::Apa, Self::Mla, Self::Ieee] {
            if upper.starts_with(style.name()) {
                return Ok(style);
            }
        }
        Err(Error::Unsupported("bibliography style"))
    }

    pub(super) fn format(self, source: &Source, number: usize) -> (String, String) {
        let Source {
            author,
            title,
            year,
            ..
        } = source;
        let date = if year.is_empty() { "n.d." } else { year };
        if author.is_empty() {
            return match self {
                Self::Apa => (format!("({title}, {date})"), format!("{title}. ({date}).")),
                Self::Mla => (format!("({title})"), format!("“{title}.” {date}.")),
                Self::Ieee => (
                    format!("[{number}]"),
                    format!("[{number}] “{title},” {date}."),
                ),
            };
        }
        match self {
            Self::Apa => (
                format!("({author}, {date})"),
                format!("{author}. ({date}). {title}."),
            ),
            Self::Mla => (
                format!("({author})"),
                format!("{author}. “{title}.” {date}."),
            ),
            Self::Ieee => (
                format!("[{number}]"),
                format!("[{number}] {author}, “{title},” {date}."),
            ),
        }
    }
}

/// Word source tag and the editable subset used by the three compact styles.
/// New authors use Word's literal (Corporate) name representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub id: String,
    pub author: String,
    pub title: String,
    pub year: String,
}

pub(super) fn check_tag(tag: &str) -> Result<()> {
    check_text(tag, 128)?;
    if tag.is_empty() || tag.contains(['\\', '"']) || tag.contains(char::is_whitespace) {
        return Err(Error::Invalid("source tag"));
    }
    Ok(())
}

fn child<'a, 'i>(n: Node<'a, 'i>, name: &str) -> Result<Option<Node<'a, 'i>>> {
    let mut nodes = n.children().filter(|c| c.has_tag_name((B, name)));
    let first = nodes.next();
    if nodes.next().is_some() {
        return Err(Error::Invalid("duplicate source property"));
    }
    Ok(first)
}

fn value(n: Node<'_, '_>, name: &str) -> Result<String> {
    Ok(child(n, name)?
        .and_then(|c| c.text())
        .unwrap_or_default()
        .to_owned())
}

impl Source {
    fn validate(&self) -> Result<()> {
        check_tag(&self.id)?;
        check_text(&self.author, 512)?;
        check_text(&self.title, 4096)?;
        check_text(&self.year, 32)
    }

    fn read(n: Node<'_, '_>) -> Result<Self> {
        let mut names = Vec::new();
        if let Some(contributors) = child(n, "Author")? {
            // Word nests Author beside Editor, Translator and other roles.
            // Older stores also put Corporate or NameList directly here.
            let authors = child(contributors, "Author")?.unwrap_or(contributors);
            for node in authors.children() {
                if node.has_tag_name((B, "Corporate")) {
                    names.push(node.text().unwrap_or_default().to_owned());
                } else if node.has_tag_name((B, "NameList")) {
                    for person in node.children().filter(|c| c.has_tag_name((B, "Person"))) {
                        let last = value(person, "Last")?;
                        let first = value(person, "First")?;
                        names.push(format!("{first} {last}").trim().to_owned());
                    }
                }
            }
        }
        let source = Self {
            id: value(n, "Tag")?,
            author: names.join(", "),
            title: value(n, "Title")?,
            year: value(n, "Year")?,
        };
        source.validate()?;
        Ok(source)
    }

    fn author_xml(&self) -> String {
        format!(
            r#"<b:Author xmlns:b="{B}"><b:Author><b:Corporate>{}</b:Corporate></b:Author></b:Author>"#,
            escaped(&self.author)
        )
    }

    fn markup(&self) -> String {
        format!(
            r#"<b:Source xmlns:b="{B}"><b:Tag>{}</b:Tag><b:SourceType>Book</b:SourceType>{}<b:Title>{}</b:Title><b:Year>{}</b:Year></b:Source>"#,
            escaped(&self.id),
            self.author_xml(),
            escaped(&self.title),
            escaped(&self.year)
        )
    }
}

fn store(xml: &str) -> Result<Document<'_>> {
    parse(xml, B, "Sources")
}

pub(super) fn read(parts: &Parts) -> Result<(CitationStyle, BTreeMap<String, Source>)> {
    let mut sources = BTreeMap::new();
    let Some(xml) = parts.get(SOURCES) else {
        return Ok((CitationStyle::default(), sources));
    };
    let doc = store(xml)?;
    let root = doc.root_element();
    for node in root.children().filter(|n| n.has_tag_name((B, "Source"))) {
        if sources.len() >= MAX_ITEMS {
            return Err(Error::Limit);
        }
        let source = Source::read(node)?;
        if sources.insert(source.id.clone(), source).is_some() {
            return Err(Error::Invalid("duplicate source tag"));
        }
    }
    Ok((CitationStyle::read(root)?, sources))
}

pub(super) fn empty() -> String {
    format!(r#"<b:Sources xmlns:b="{B}" SelectedStyle="\APA.XSL" StyleName="APA"></b:Sources>"#)
}

pub(super) fn style(parts: &mut Parts, style: CitationStyle) -> Result<()> {
    let blank = empty();
    let xml = parts.get(SOURCES).map_or(blank.as_str(), AsRef::as_ref);
    let doc = store(xml)?;
    let root = doc.root_element();
    let mut edits = Vec::new();
    let name = style.name();
    let mut additions = String::new();
    for (key, new) in [
        ("StyleName", name.to_owned()),
        ("SelectedStyle", format!(r"\{name}.XSL")),
    ] {
        if let Some(attr) = root.attribute_node(key) {
            edits.push((attr.range_value(), new));
        } else {
            additions.push_str(&format!(r#" {key}="{new}""#));
        }
    }
    if !additions.is_empty() {
        let (_, qname) =
            crate::model::opening_tag(&xml[root.range()]).ok_or(Error::Invalid("source root"))?;
        let at = root.range().start + 1 + qname.len();
        edits.push((at..at, additions));
    }
    let new_xml = patch(xml, edits)?;
    put(parts, SOURCES, new_xml);
    Ok(())
}

pub(super) fn change(parts: &mut Parts, id: &str, replacement: Option<&Source>) -> Result<()> {
    check_tag(id)?;
    if let Some(source) = replacement {
        source.validate()?;
    }
    let blank = empty();
    let xml = parts.get(SOURCES).map_or(blank.as_str(), AsRef::as_ref);
    let doc = store(xml)?;
    let root = doc.root_element();
    let mut edits = Vec::new();
    let existing = root.children().find(|n| {
        n.has_tag_name((B, "Source"))
            && n.children()
                .any(|c| c.has_tag_name((B, "Tag")) && c.text() == Some(id))
    });
    match (existing, replacement) {
        (None, None) => return Err(Error::Index),
        (None, Some(source)) => edits.push(append(xml, root, source.markup())?),
        (Some(node), None) => edits.push((node.range(), String::new())),
        (Some(node), Some(source)) => {
            let old = Source::read(node)?;
            if old.author != source.author {
                edits.push(if let Some(n) = child(node, "Author")? {
                    // The outer Author can also contain editors and translators.
                    let literal = format!(
                        r#"<b:Corporate xmlns:b="{B}">{}</b:Corporate>"#,
                        escaped(&source.author)
                    );
                    if let Some(persons) = child(n, "Author")? {
                        replace_contents(xml, persons, literal)?
                    } else if let Some(old) = child(n, "Corporate")?.or(child(n, "NameList")?) {
                        (old.range(), literal)
                    } else {
                        append(
                            xml,
                            n,
                            format!(r#"<b:Author xmlns:b="{B}">{literal}</b:Author>"#),
                        )?
                    }
                } else {
                    append(xml, node, source.author_xml())?
                });
            }
            for (key, prior, new) in [
                ("Title", &old.title, &source.title),
                ("Year", &old.year, &source.year),
            ] {
                if prior != new {
                    let text = escaped(new);
                    edits.push(if let Some(n) = child(node, key)? {
                        replace_contents(xml, n, text)?
                    } else {
                        append(
                            xml,
                            node,
                            format!(r#"<b:{key} xmlns:b="{B}">{text}</b:{key}>"#),
                        )?
                    });
                }
            }
        }
    }
    let new_xml = patch(xml, edits)?;
    put(parts, SOURCES, new_xml);
    Ok(())
}
