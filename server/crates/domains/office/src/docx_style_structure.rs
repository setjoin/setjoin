//! B14 preflight for decoded template declarations and section layout snapshots.
//! This operates on borrowed data before a template switch or preview. Package
//! admission and relationship target existence belong to the DOCX reader.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use setjoin_office_docx::{
    header_footer_sections::{self, Binding, MAX_RELATIONSHIPS, MAX_SECTIONS},
    pagination::PageNumberStart,
    style_cascade_guard::{
        MAX_ATTRIBUTE_BYTES, MAX_CHAIN_PROPERTIES, MAX_DEPTH, MAX_PROPERTIES_PER_STYLE, MAX_STYLES,
        MAX_STYLE_ID_BYTES,
    },
    templates::{self, Formatting, Kind, Style},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    StyleLimit,
    InvalidStyleId,
    DuplicateStyleId,
    MissingStyle,
    StyleKindMismatch,
    InheritanceCycle,
    DepthLimit,
    PropertyLimit,
    SectionLimit,
    ParagraphRange(usize),
    HeaderChain(usize),
    FooterChain(usize),
    PageNumbering(usize),
}

/// An immutable index over the original declarations, including unused styles.
#[derive(Debug)]
pub struct StyleTable<'a>(BTreeMap<&'a str, &'a Style>);

fn check_id(id: &str) -> Result<(), Error> {
    if id.is_empty()
        || id.len() > MAX_STYLE_ID_BYTES
        || id.trim() != id
        || id.contains(char::is_control)
    {
        return Err(Error::InvalidStyleId);
    }
    Ok(())
}

fn check_properties(properties: &Formatting) -> Result<(), Error> {
    if properties.len() > MAX_PROPERTIES_PER_STYLE
        || properties.iter().any(|(key, value)| {
            key.is_empty() || key.len() > MAX_ATTRIBUTE_BYTES || value.len() > MAX_ATTRIBUTE_BYTES
        })
    {
        return Err(Error::PropertyLimit);
    }
    Ok(())
}

/// Supply declarations before deduplication and the document's referenced
/// (kind, ID) pairs, including references from headers and footers.
pub fn validate_styles<'a>(
    declarations: &[(&'a str, &'a Style)],
    references: &[(Kind, &str)],
) -> Result<StyleTable<'a>, Error> {
    if declarations.len() > MAX_STYLES {
        return Err(Error::StyleLimit);
    }
    let mut table = StyleTable(BTreeMap::new());
    for &(id, style) in declarations {
        check_id(id)?;
        if table.0.insert(id, style).is_some() {
            return Err(Error::DuplicateStyleId);
        }
        check_properties(&style.properties)?;
    }
    for &(id, style) in declarations {
        table.chain(style.kind, id)?;
        if let Some(next) = &style.next {
            if style.kind != Kind::Paragraph {
                return Err(Error::StyleKindMismatch);
            }
            table.lookup(Kind::Paragraph, next)?;
        }
        if let Some(link) = &style.link {
            let paired = match style.kind {
                Kind::Paragraph => Kind::Character,
                Kind::Character => Kind::Paragraph,
                _ => return Err(Error::StyleKindMismatch),
            };
            table.lookup(paired, link)?;
        }
    }
    for &(kind, id) in references {
        table.lookup(kind, id)?;
    }
    Ok(table)
}

impl<'a> StyleTable<'a> {
    fn lookup(&self, kind: Kind, id: &str) -> Result<(&'a str, &'a Style), Error> {
        check_id(id)?;
        let (&key, &style) = self.0.get_key_value(id).ok_or(Error::MissingStyle)?;
        if style.kind != kind {
            return Err(Error::StyleKindMismatch);
        }
        Ok((key, style))
    }

    // Only basedOn is an inheritance edge. Charge overridden leaves too.
    fn chain(&self, kind: Kind, id: &str) -> Result<Vec<(&'a str, &'a Style)>, Error> {
        let mut path: Vec<(&str, &Style)> = Vec::new();
        let mut remaining = MAX_CHAIN_PROPERTIES;
        let mut current = id;
        loop {
            if path.iter().any(|&(key, _)| key == current) {
                return Err(Error::InheritanceCycle);
            }
            if path.len() == MAX_DEPTH {
                return Err(Error::DepthLimit);
            }
            let (key, style) = self.lookup(kind, current)?;
            remaining = remaining
                .checked_sub(style.properties.len())
                .ok_or(Error::PropertyLimit)?;
            path.push((key, style));
            let Some(parent) = &style.based_on else { break };
            current = parent;
        }
        Ok(path)
    }

    /// Resolve declarations by leaf key, preserving explicit off, zero and
    /// empty values. Direct formatting wins last. Word toggle evaluation for
    /// rendering is a separate operation in the template editor.
    pub fn resolve<'b>(
        &'b self,
        kind: Kind,
        id: &str,
        direct: &'b Formatting,
    ) -> Result<BTreeMap<&'b str, &'b str>, Error> {
        check_properties(direct)?;
        let mut result = BTreeMap::new();
        let chain = self.chain(kind, id)?;
        for properties in chain
            .into_iter()
            .rev()
            .map(|(_, s)| &s.properties)
            .chain([direct])
        {
            for (key, value) in properties {
                result.insert(key.as_str(), value.as_str());
            }
        }
        Ok(result)
    }
}

/// Pair the template's explicit declarations with the resolved bindings and
/// displayed page span from the same revision. Include the implicit final section.
#[derive(Clone, Copy, Debug)]
pub struct Section<'a> {
    pub declared: &'a templates::Section,
    pub resolved: &'a header_footer_sections::Section,
    pub numbering: PageNumberStart,
    pub first_page: u32,
    pub page_count: u32,
}

/// Check half-open paragraph coverage, all six slots (even when hidden), and
/// one-based numbering. Section indices in diagnostics are zero-based.
pub fn validate_sections(sections: &[Section<'_>], paragraph_count: usize) -> Result<(), Error> {
    if sections.is_empty() || sections.len() > MAX_SECTIONS {
        return Err(Error::SectionLimit);
    }
    let mut targets = BTreeMap::new();
    let mut next_paragraph = 0;
    let mut last_page = 0u32;
    let blank = header_footer_sections::Section::default();
    let mut previous = &blank;
    for (index, section) in sections.iter().enumerate() {
        let range = &section.declared.paragraphs;
        let final_section = index + 1 == sections.len();
        if range.start != next_paragraph
            || range.end < range.start
            || range.end > paragraph_count
            || (!final_section && range.is_empty())
            || (final_section && range.end != paragraph_count)
        {
            return Err(Error::ParagraphRange(index));
        }
        next_paragraph = range.end;
        section.check_bindings(index, previous, &mut targets)?;
        previous = section.resolved;
        let invalid = Error::PageNumbering(index);
        let first = match section.numbering {
            PageNumberStart::Continue => last_page.checked_add(1).ok_or(invalid)?,
            PageNumberStart::StartAt(n) => n,
        };
        if first == 0 || first != section.first_page {
            return Err(invalid);
        }
        let offset = section.page_count.checked_sub(1).ok_or(invalid)?;
        last_page = first.checked_add(offset).ok_or(invalid)?;
    }
    Ok(())
}

impl<'a> Section<'a> {
    fn check_bindings(
        &self,
        index: usize,
        previous: &header_footer_sections::Section,
        targets: &mut BTreeMap<&'a str, &'a str>,
    ) -> Result<(), Error> {
        let current = self.resolved;
        let headers = &self.declared.headers;
        let footers = &self.declared.footers;
        for (slots, error) in [
            (headers, Error::HeaderChain(index)),
            (footers, Error::FooterChain(index)),
        ] {
            if slots.len() > 3
                || slots
                    .keys()
                    .any(|key| !matches!(key.as_str(), "default" | "first" | "even"))
            {
                return Err(error);
            }
        }
        for (name, now, prior) in [
            ("default", &current.default, &previous.default),
            ("first", &current.first, &previous.first),
            ("even", &current.even, &previous.even),
        ] {
            for (declarations, binding, inherited, prefix, error) in [
                (
                    headers,
                    &now.header,
                    &prior.header,
                    "word/header",
                    Error::HeaderChain(index),
                ),
                (
                    footers,
                    &now.footer,
                    &prior.footer,
                    "word/footer",
                    Error::FooterChain(index),
                ),
            ] {
                if let Some(id) = declarations.get(name) {
                    let binding = binding.as_ref().ok_or(error)?;
                    check_binding(binding, id, index, prefix, targets).ok_or(error)?;
                } else if binding != inherited {
                    return Err(error);
                }
            }
        }
        Ok(())
    }
}

fn check_binding<'a>(
    binding: &'a Binding,
    id: &str,
    index: usize,
    prefix: &str,
    targets: &mut BTreeMap<&'a str, &'a str>,
) -> Option<()> {
    if binding.source_section != index
        || id.len() > 128
        || !id.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        || binding.relationship_id != id
        || binding.part_name.len() > 128
    {
        return None;
    }
    let number = binding
        .part_name
        .strip_prefix(prefix)?
        .strip_suffix(".xml")?;
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let name = binding.part_name.as_str();
    let target = *targets
        .entry(binding.relationship_id.as_str())
        .or_insert(name);
    (target == name && targets.len() <= MAX_RELATIONSHIPS).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use header_footer_sections::Section as Resolved;
    use templates::Section as Declared;

    fn paragraph(parent: Option<&str>) -> Style {
        Style {
            kind: Kind::Paragraph,
            based_on: parent.map(String::from),
            next: None,
            link: None,
            properties: Formatting::new(),
        }
    }

    #[test]
    fn forward_chain_preserves_overrides_and_shared_base() -> Result<(), Error> {
        let mut base = paragraph(None);
        base.properties = Formatting::from([
            ("rPr.b".into(), "1".into()),
            ("rPr.sz".into(), "24".into()),
            ("pPr.spacing.after".into(), "120".into()),
            ("pPr.spacing.before".into(), "40".into()),
        ]);
        let original = base.properties.clone();
        let mut body = paragraph(Some("Base"));
        body.properties.insert("rPr.b".into(), "0".into());
        let mut lead = paragraph(Some("Body"));
        lead.properties
            .insert("pPr.spacing.after".into(), "0".into());
        let sibling = paragraph(Some("Base"));
        let table = validate_styles(
            &[
                ("Lead", &lead),
                ("Body", &body),
                ("Other", &sibling),
                ("Base", &base),
            ],
            &[(Kind::Paragraph, "Lead")],
        )?;
        let direct = Formatting::from([("rPr.sz".into(), "18".into())]);
        assert_eq!(
            table.resolve(Kind::Paragraph, "Lead", &direct)?,
            BTreeMap::from([
                ("rPr.b", "0"),
                ("rPr.sz", "18"),
                ("pPr.spacing.after", "0"),
                ("pPr.spacing.before", "40"),
            ])
        );
        let empty = Formatting::new();
        assert_eq!(
            table
                .resolve(Kind::Paragraph, "Lead", &empty)?
                .get("rPr.sz"),
            Some(&"24")
        );
        assert_eq!(
            table
                .resolve(Kind::Paragraph, "Other", &empty)?
                .get("rPr.b"),
            Some(&"1")
        );
        assert_eq!(base.properties, original);
        Ok(())
    }

    #[test]
    fn only_based_on_inherits() -> Result<(), Error> {
        let mut p = paragraph(None);
        p.next = Some("P".into());
        p.link = Some("C".into());
        let mut c = paragraph(None);
        c.kind = Kind::Character;
        c.link = Some("P".into());
        c.properties.insert("rPr.b".into(), "1".into());
        let table = validate_styles(&[("P", &p), ("C", &c)], &[])?;
        assert!(table
            .resolve(Kind::Paragraph, "P", &Formatting::new())?
            .is_empty());
        assert_eq!(
            validate_styles(&[("P", &p)], &[]).unwrap_err(),
            Error::MissingStyle
        );
        p.based_on = Some("C".into());
        assert_eq!(
            validate_styles(&[("P", &p), ("C", &c)], &[]).unwrap_err(),
            Error::StyleKindMismatch
        );
        Ok(())
    }

    #[test]
    fn rejects_duplicate_missing_and_cyclic_styles_even_when_unused() {
        let base = paragraph(None);
        let a = paragraph(Some("B"));
        let b = paragraph(Some("A"));
        for (declarations, expected) in [
            (vec![("A", &base), ("A", &a)], Error::DuplicateStyleId),
            (vec![("A", &a)], Error::MissingStyle),
            (vec![("A", &b)], Error::InheritanceCycle),
            (
                vec![("Root", &base), ("A", &a), ("B", &b)],
                Error::InheritanceCycle,
            ),
            (vec![(" ", &base)], Error::InvalidStyleId),
        ] {
            assert_eq!(validate_styles(&declarations, &[]).unwrap_err(), expected);
        }
        assert_eq!(
            validate_styles(&[("Body", &base)], &[(Kind::Paragraph, "body")]).unwrap_err(),
            Error::MissingStyle
        );
    }

    #[test]
    fn depth_counts_both_endpoints_even_after_a_shared_base_was_checked() {
        let styles: Vec<_> = (0..=MAX_DEPTH)
            .map(|i| {
                let parent = i.checked_sub(1).map(|n| n.to_string());
                (i.to_string(), paragraph(parent.as_deref()))
            })
            .collect();
        let mut entries: Vec<_> = styles.iter().map(|(id, s)| (id.as_str(), s)).collect();
        assert_eq!(
            validate_styles(&entries, &[]).unwrap_err(),
            Error::DepthLimit
        );
        entries.pop();
        assert!(validate_styles(&entries, &[]).is_ok());
    }

    #[test]
    fn bounds_declarations_and_direct_formatting() -> Result<(), Error> {
        let base = paragraph(None);
        let ids: Vec<_> = (0..=MAX_STYLES).map(|n| n.to_string()).collect();
        let mut entries: Vec<_> = ids.iter().map(|id| (id.as_str(), &base)).collect();
        assert_eq!(
            validate_styles(&entries, &[]).unwrap_err(),
            Error::StyleLimit
        );
        entries.pop();
        let table = validate_styles(&entries, &[])?;
        let mut direct = Formatting::from([("rPr.color".into(), String::new())]);
        assert_eq!(
            table
                .resolve(Kind::Paragraph, "0", &direct)?
                .get("rPr.color"),
            Some(&"")
        );
        direct.insert("rPr.color".into(), "x".repeat(MAX_ATTRIBUTE_BYTES + 1));
        assert_eq!(
            table.resolve(Kind::Paragraph, "0", &direct),
            Err(Error::PropertyLimit)
        );
        Ok(())
    }

    fn section<'a>(declared: &'a Declared, resolved: &'a Resolved, first_page: u32) -> Section<'a> {
        Section {
            declared,
            resolved,
            numbering: PageNumberStart::Continue,
            first_page,
            page_count: 1,
        }
    }

    fn binding(id: &str, part: &str, source_section: usize) -> Binding {
        Binding {
            relationship_id: id.into(),
            part_name: part.into(),
            source_section,
        }
    }

    #[test]
    fn hidden_slots_inherit_independently_and_cannot_skip_an_override() {
        let mut a = Declared {
            paragraphs: 0..4,
            ..Declared::default()
        };
        a.headers.insert("first".into(), "h1".into());
        a.footers.insert("even".into(), "f1".into());
        let mut b = Declared {
            paragraphs: 4..5,
            ..Declared::default()
        };
        b.headers.insert("first".into(), "h2".into());
        let c = Declared {
            paragraphs: 5..5,
            ..Declared::default()
        };
        let mut one = Resolved::default();
        one.first.header = Some(binding("h1", "word/header1.xml", 0));
        one.even.footer = Some(binding("f1", "word/footer1.xml", 0));
        let mut two = one.clone();
        two.first.header = Some(binding("h2", "word/header2.xml", 1));
        let check = |tail: &Resolved| {
            validate_sections(
                &[
                    section(&a, &one, 1),
                    section(&b, &two, 2),
                    section(&c, tail, 3),
                ],
                5,
            )
        };
        assert_eq!(check(&two), Ok(()));
        assert_eq!(check(&one), Err(Error::HeaderChain(2)));
        let mut dropped = two.clone();
        dropped.even.footer = None;
        assert_eq!(check(&dropped), Err(Error::FooterChain(2)));
    }

    #[test]
    fn refuses_orphan_wrong_kind_and_retargeted_bindings() {
        let mut a = Declared {
            paragraphs: 0..1,
            ..Declared::default()
        };
        let mut one = Resolved::default();
        one.default.footer = Some(binding("r1", "word/footer1.xml", 0));
        assert_eq!(
            validate_sections(&[section(&a, &one, 1)], 1),
            Err(Error::FooterChain(0))
        );
        a.footers.insert("default".into(), "r1".into());
        for bad in [
            None,
            Some(binding("r1", "word/header1.xml", 0)),
            Some(binding("r1", "word/footer1.xml", 1)),
            Some(binding("r2", "word/footer1.xml", 0)),
        ] {
            let mut wrong = Resolved::default();
            wrong.default.footer = bad;
            assert_eq!(
                validate_sections(&[section(&a, &wrong, 1)], 1),
                Err(Error::FooterChain(0))
            );
        }
        let mut b = Declared {
            paragraphs: 1..2,
            ..Declared::default()
        };
        b.footers.insert("default".into(), "r1".into());
        let mut two = Resolved::default();
        two.default.footer = Some(binding("r1", "word/footer2.xml", 1));
        assert_eq!(
            validate_sections(&[section(&a, &one, 1), section(&b, &two, 2)], 2),
            Err(Error::FooterChain(1))
        );
    }

    #[test]
    fn numbering_continues_or_restarts_without_wrapping() {
        let a = Declared {
            paragraphs: 0..1,
            ..Declared::default()
        };
        let b = Declared {
            paragraphs: 1..2,
            ..Declared::default()
        };
        let blank = Resolved::default();
        let mut first = section(&a, &blank, 1);
        first.page_count = 3;
        let mut second = section(&b, &blank, 4);
        assert_eq!(validate_sections(&[first, second], 2), Ok(()));
        second.first_page = 1;
        assert_eq!(
            validate_sections(&[first, second], 2),
            Err(Error::PageNumbering(1))
        );
        second.numbering = PageNumberStart::StartAt(1);
        first.page_count = u32::MAX;
        assert_eq!(validate_sections(&[first, second], 2), Ok(()));
        second.numbering = PageNumberStart::StartAt(5);
        assert_eq!(
            validate_sections(&[first, second], 2),
            Err(Error::PageNumbering(1))
        );
        second.numbering = PageNumberStart::Continue;
        assert_eq!(
            validate_sections(&[first, second], 2),
            Err(Error::PageNumbering(1))
        );
        for (start, count) in [(0, 1), (1, 0), (u32::MAX, 2)] {
            first.numbering = PageNumberStart::StartAt(start);
            first.first_page = start;
            first.page_count = count;
            assert_eq!(validate_sections(&[first], 1), Err(Error::PageNumbering(0)));
        }
    }

    #[test]
    fn covers_all_paragraphs_and_caps_sections_including_the_tail() {
        let blank = Resolved::default();
        let declarations: Vec<_> = (0..=MAX_SECTIONS)
            .map(|i| Declared {
                paragraphs: i..i + 1,
                ..Declared::default()
            })
            .collect();
        let mut sections: Vec<_> = declarations
            .iter()
            .enumerate()
            .map(|(i, d)| section(d, &blank, i as u32 + 1))
            .collect();
        assert_eq!(validate_sections(&[], 0), Err(Error::SectionLimit));
        assert_eq!(
            validate_sections(&sections, MAX_SECTIONS + 1),
            Err(Error::SectionLimit)
        );
        sections.pop();
        assert_eq!(validate_sections(&sections, MAX_SECTIONS), Ok(()));
        assert_eq!(
            validate_sections(&sections, MAX_SECTIONS + 1),
            Err(Error::ParagraphRange(MAX_SECTIONS - 1))
        );
        sections.remove(1);
        assert_eq!(
            validate_sections(&sections, MAX_SECTIONS),
            Err(Error::ParagraphRange(1))
        );
    }
}
