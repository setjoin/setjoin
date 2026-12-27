//! Read-only evaluation of an unpacked WordprocessingML numbering part.
//!
//! Parse once per document and call [NumberingListPlan::advance] for each
//! numbered paragraph in reading order. The caller resolves paragraph styles
//! and skips unnumbered paragraphs (including numId zero). Labels exclude
//! indentation, font mapping and the trailing tab/space specified by w:suff.
//!
//! As in the template editor, a missing start is zero. The default format
//! is decimal and omitted level text is empty. Only self and earlier counter
//! references are allowed. Style indirection requires styles.xml, so even
//! unused numStyleLink chains are refused rather than followed.
//!
//! Limits are 4,096 abstract definitions and 4,096 concrete lists per part,
//! 256 UTF-8 bytes per level template and 1,024 bytes per rendered label.
//! Roman numerals cover 1 through 3,999. Letter counters start at one
//! and repeat a single letter after Z. Bullet text is literal.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::WML_NS as W;

const LEVELS: usize = 9;
const MAX_LISTS: usize = 4096;
const MAX_TEXT_BYTES: usize = 256;
const MAX_LABEL_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid(&'static str),
    Unsupported(&'static str),
    Limit(&'static str),
    MissingAbstractNum(u32),
    MissingNumId(u32),
    MissingLevel(u8),
    CounterOverflow,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX numbering error {self:?}")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;
type Levels = [Option<Level>; LEVELS];

#[derive(Debug, Clone)]
enum Format {
    Decimal,
    LowerLetter,
    UpperLetter,
    LowerRoman,
    UpperRoman,
    Bullet(Arc<str>),
}

#[derive(Debug, Clone, Copy)]
enum Token {
    Literal(char),
    Counter(u8),
}

#[derive(Debug, Clone)]
struct Level {
    start: u32,
    restart_after: Option<u8>,
    format: Format,
    pattern: Arc<[Token]>,
}

#[derive(Debug)]
struct List {
    levels: Levels,
    counters: [Option<u32>; LEVELS],
}

/// Each concrete w:num owns its counters, even when definitions are shared.
#[derive(Debug)]
pub struct NumberingListPlan {
    lists: BTreeMap<u32, List>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListLabel {
    /// The current level's numeric counter, including for a bullet.
    pub value: u32,
    /// Plain text after substituting one-based %1 through %9 references.
    pub text: String,
}

impl NumberingListPlan {
    /// Validate all definitions and overrides, including forward num references.
    pub fn parse(xml: &str) -> Result<Self> {
        let doc = parse_xml(xml)?;
        let root = doc.root_element();
        if !root.has_tag_name((W, "numbering")) {
            return Err(Error::Invalid("numbering"));
        }
        check_children(root, &["abstractNum", "num", "numIdMacAtCleanup"])?;
        let mut definitions = BTreeMap::new();
        for node in children(root, "abstractNum") {
            if definitions.len() >= MAX_LISTS {
                return Err(Error::Limit("abstractNum"));
            }
            let id = number(node, "abstractNumId")?;
            let levels = parse_definition(node)?;
            if definitions.insert(id, levels).is_some() {
                return Err(Error::Invalid("duplicate abstractNumId"));
            }
        }

        let mut lists = BTreeMap::new();
        for node in children(root, "num") {
            if lists.len() >= MAX_LISTS {
                return Err(Error::Limit("num"));
            }
            check_children(node, &["abstractNumId", "lvlOverride"])?;
            let id = number(node, "numId")?;
            if id == 0 || lists.contains_key(&id) {
                return Err(Error::Invalid("numId"));
            }
            let base =
                value_number(node, "abstractNumId")?.ok_or(Error::Invalid("abstractNumId"))?;
            let mut levels = definitions
                .get(&base)
                .ok_or(Error::MissingAbstractNum(base))?
                .clone();
            apply_overrides(node, &mut levels)?;
            lists.insert(
                id,
                List {
                    levels,
                    counters: [None; LEVELS],
                },
            );
        }
        Ok(Self { lists })
    }

    /// Advance exactly one level. Errors leave all counters unchanged.
    /// An ancestor with no paragraph yet contributes its effective start
    /// to a label without consuming that ancestor's first number.
    pub fn advance(&mut self, num_id: u32, ilvl: u8) -> Result<ListLabel> {
        let index = level_index(ilvl)?;
        let list = self
            .lists
            .get_mut(&num_id)
            .ok_or(Error::MissingNumId(num_id))?;
        let level = list
            .levels
            .get(index)
            .and_then(Option::as_ref)
            .ok_or(Error::MissingLevel(ilvl))?;
        let mut counters = list.counters;
        let current = counters.get_mut(index).ok_or(Error::Invalid("ilvl"))?;
        let value = match *current {
            None => level.start,
            Some(previous) => previous.checked_add(1).ok_or(Error::CounterOverflow)?,
        };
        *current = Some(value);
        // A restart selector names the deepest ancestor that resets this
        // level. Advancing any higher ancestor also triggers the reset.
        for (slot, definition) in counters.iter_mut().zip(&list.levels) {
            if definition
                .as_ref()
                .and_then(|l| l.restart_after)
                .is_some_and(|r| ilvl <= r)
            {
                *slot = None;
            }
        }
        let text = level.render(&list.levels, &counters)?;
        list.counters = counters;
        Ok(ListLabel { value, text })
    }
}

impl Level {
    fn render(&self, levels: &Levels, counters: &[Option<u32>; LEVELS]) -> Result<String> {
        let mut text = String::new();
        for token in self.pattern.iter() {
            match *token {
                Token::Literal(c) => text.push(c),
                Token::Counter(i) => {
                    let target = usize::from(i);
                    let source = levels
                        .get(target)
                        .and_then(Option::as_ref)
                        .ok_or(Error::MissingLevel(i))?;
                    let n = counters
                        .get(target)
                        .copied()
                        .flatten()
                        .unwrap_or(source.start);
                    source.format.append(n, &mut text)?;
                }
            }
            if text.len() > MAX_LABEL_BYTES {
                return Err(Error::Limit("label"));
            }
        }
        Ok(text)
    }
}

fn parse_xml(xml: &str) -> Result<Document<'_>> {
    if xml.len() > crate::Limits::default().max_document_xml_bytes {
        return Err(Error::Limit("numbering.xml"));
    }
    // Bound namespace expansion and attribute comparisons before tree construction.
    let mut namespaces = 0usize;
    for fragment in xml.split('<').skip(1) {
        let header = crate::model::tag_header(fragment).unwrap_or(fragment);
        namespaces = namespaces
            .checked_add(header.matches("xmlns").count())
            .ok_or(Error::Limit("namespaces"))?;
        if namespaces > 256 || header.matches('=').count() > 128 {
            return Err(Error::Limit("XML attributes"));
        }
    }
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 262_144,
            ..Default::default()
        },
    )
    .map_err(|_| Error::Invalid("XML"))?;
    for node in doc.descendants() {
        if node.ancestors().nth(65).is_some() || node.attributes().any(|a| a.value().len() > 4096) {
            return Err(Error::Limit("XML depth or attribute"));
        }
        if node.is_pi() || (node.is_text() && node.text().is_some_and(|s| !s.trim().is_empty())) {
            return Err(Error::Invalid("XML content"));
        }
    }
    Ok(doc)
}

fn check_children(node: Node<'_, '_>, names: &[&str]) -> Result<()> {
    for child in node.children().filter(Node::is_element) {
        let tag = child.tag_name();
        if tag.namespace() != Some(W) || !names.contains(&tag.name()) {
            return Err(Error::Unsupported("numbering element"));
        }
    }
    Ok(())
}

fn children<'a>(node: Node<'a, 'a>, name: &'static str) -> impl Iterator<Item = Node<'a, 'a>> {
    node.children().filter(move |c| c.has_tag_name((W, name)))
}

fn child<'a>(node: Node<'a, 'a>, name: &'static str) -> Result<Option<Node<'a, 'a>>> {
    let mut nodes = children(node, name);
    let first = nodes.next();
    if nodes.next().is_some() {
        return Err(Error::Invalid(name));
    }
    Ok(first)
}

fn attr<'a>(node: Node<'a, '_>, name: &'static str) -> Result<&'a str> {
    node.attribute((W, name)).ok_or(Error::Invalid(name))
}

fn number(node: Node<'_, '_>, name: &'static str) -> Result<u32> {
    attr(node, name)?.parse().map_err(|_| Error::Invalid(name))
}

fn value_number(node: Node<'_, '_>, name: &'static str) -> Result<Option<u32>> {
    child(node, name)?
        .map(|n| {
            check_children(n, &[])?;
            number(n, "val")
        })
        .transpose()
}

fn level_index(ilvl: u8) -> Result<usize> {
    let index = usize::from(ilvl);
    if index >= LEVELS {
        return Err(Error::Invalid("ilvl"));
    }
    Ok(index)
}

fn level_id(node: Node<'_, '_>) -> Result<u8> {
    let id = u8::try_from(number(node, "ilvl")?).map_err(|_| Error::Invalid("ilvl"))?;
    level_index(id)?;
    Ok(id)
}

fn parse_definition(node: Node<'_, '_>) -> Result<Levels> {
    if child(node, "numStyleLink")?.is_some() {
        return Err(Error::Unsupported("numStyleLink"));
    }
    check_children(
        node,
        &["nsid", "multiLevelType", "tmpl", "name", "styleLink", "lvl"],
    )?;
    let mut levels = Levels::default();
    for n in children(node, "lvl") {
        let id = level_id(n)?;
        let slot = levels
            .get_mut(usize::from(id))
            .ok_or(Error::Invalid("ilvl"))?;
        if slot.replace(parse_level(n, id)?).is_some() {
            return Err(Error::Invalid("duplicate level"));
        }
    }
    if levels.iter().all(Option::is_none) {
        return Err(Error::Invalid("empty abstractNum"));
    }
    for level in levels.iter().flatten() {
        validate_references(level, &levels)?;
    }
    Ok(levels)
}

fn validate_references(level: &Level, levels: &Levels) -> Result<()> {
    for token in level.pattern.iter() {
        if let Token::Counter(i) = *token {
            if levels.get(usize::from(i)).is_none_or(Option::is_none) {
                return Err(Error::MissingLevel(i));
            }
        }
    }
    Ok(())
}

fn apply_overrides(node: Node<'_, '_>, levels: &mut Levels) -> Result<()> {
    let mut seen = [false; LEVELS];
    for change in children(node, "lvlOverride") {
        check_children(change, &["startOverride", "lvl"])?;
        let id = level_id(change)?;
        let index = usize::from(id);
        let used = seen.get_mut(index).ok_or(Error::Invalid("ilvl"))?;
        if *used {
            return Err(Error::Invalid("duplicate lvlOverride"));
        }
        *used = true;
        let start = value_number(change, "startOverride")?;
        let replacement = child(change, "lvl")?
            .map(|n| {
                if level_id(n)? != id {
                    return Err(Error::Invalid("override ilvl"));
                }
                let level = parse_level(n, id)?;
                validate_references(&level, levels)?;
                Ok(level)
            })
            .transpose()?;
        if start.is_none() && replacement.is_none() {
            return Err(Error::Invalid("empty lvlOverride"));
        }
        let target = levels
            .get_mut(index)
            .and_then(Option::as_mut)
            .ok_or(Error::MissingLevel(id))?;
        if let Some(level) = replacement {
            *target = level;
        }
        if let Some(start) = start {
            target.start = start;
        }
    }
    Ok(())
}

fn parse_level(node: Node<'_, '_>, id: u8) -> Result<Level> {
    check_children(
        node,
        &[
            "start",
            "numFmt",
            "lvlRestart",
            "pStyle",
            "suff",
            "lvlText",
            "lvlJc",
            "pPr",
            "rPr",
        ],
    )?;
    let restart = value_number(node, "lvlRestart")?.unwrap_or(u32::from(id));
    if restart > u32::from(id) {
        return Err(Error::Invalid("lvlRestart"));
    }
    let restart_after = u8::try_from(restart)
        .map_err(|_| Error::Invalid("lvlRestart"))?
        .checked_sub(1);
    let text = match child(node, "lvlText")? {
        Some(n) => {
            check_children(n, &[])?;
            if n.has_attribute((W, "null")) {
                return Err(Error::Unsupported("lvlText null"));
            }
            attr(n, "val")?
        }
        None => "",
    };
    if text.len() > MAX_TEXT_BYTES {
        return Err(Error::Limit("lvlText"));
    }
    let name = match child(node, "numFmt")? {
        Some(n) => {
            check_children(n, &[])?;
            attr(n, "val")?
        }
        None => "decimal",
    };
    let format = match name {
        "decimal" => Format::Decimal,
        "lowerLetter" => Format::LowerLetter,
        "upperLetter" => Format::UpperLetter,
        "lowerRoman" => Format::LowerRoman,
        "upperRoman" => Format::UpperRoman,
        "bullet" => Format::Bullet(text.into()),
        _ => return Err(Error::Unsupported("numFmt")),
    };
    let pattern = if matches!(format, Format::Bullet(_)) {
        Arc::from([Token::Counter(id)])
    } else {
        parse_pattern(text, id)?
    };
    Ok(Level {
        start: value_number(node, "start")?.unwrap_or(0),
        restart_after,
        format,
        pattern,
    })
}

fn parse_pattern(text: &str, id: u8) -> Result<Arc<[Token]>> {
    let mut tokens = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' && chars.peek().is_some_and(char::is_ascii_digit) {
            let digit = chars
                .next()
                .and_then(|d| d.to_digit(10))
                .ok_or(Error::Invalid("lvlText"))?;
            let index = u8::try_from(digit)
                .ok()
                .and_then(|d| d.checked_sub(1))
                .ok_or(Error::Invalid("lvlText"))?;
            // Self references read the raw counter, never the rendered label.
            // A reference to a deeper level could form a cycle.
            if index > id || chars.peek().is_some_and(char::is_ascii_digit) {
                return Err(Error::Invalid("lvlText reference"));
            }
            tokens.push(Token::Counter(index));
        } else {
            tokens.push(Token::Literal(c));
        }
    }
    Ok(tokens.into())
}

impl Format {
    fn append(&self, n: u32, out: &mut String) -> Result<()> {
        match self {
            Self::Decimal => out.push_str(&n.to_string()),
            Self::Bullet(text) => out.push_str(text),
            Self::LowerLetter | Self::UpperLetter => {
                // Word repeats a single letter for each additional group of 26:
                // ... Y, Z, AA, BB, ... ZZ, AAA.
                let zero = n.checked_sub(1).ok_or(Error::Invalid("letter counter"))?;
                let count = usize::try_from(n.div_ceil(26)).map_err(|_| Error::Limit("label"))?;
                if out
                    .len()
                    .checked_add(count)
                    .is_none_or(|len| len > MAX_LABEL_BYTES)
                {
                    return Err(Error::Limit("label"));
                }
                let first = if matches!(self, Self::LowerLetter) {
                    b'a'
                } else {
                    b'A'
                };
                let offset =
                    u8::try_from(zero % 26).map_err(|_| Error::Invalid("letter counter"))?;
                let letter = first
                    .checked_add(offset)
                    .ok_or(Error::Invalid("letter counter"))?;
                out.extend(std::iter::repeat_n(char::from(letter), count));
            }
            Self::LowerRoman | Self::UpperRoman => {
                if !(1..=3999).contains(&n) {
                    return Err(Error::Invalid("Roman counter"));
                }
                let mut rest = n;
                for (value, symbol) in [
                    (1000, "M"),
                    (900, "CM"),
                    (500, "D"),
                    (400, "CD"),
                    (100, "C"),
                    (90, "XC"),
                    (50, "L"),
                    (40, "XL"),
                    (10, "X"),
                    (9, "IX"),
                    (5, "V"),
                    (4, "IV"),
                    (1, "I"),
                ] {
                    while let Some(next) = rest.checked_sub(value) {
                        if matches!(self, Self::LowerRoman) {
                            out.extend(symbol.chars().map(|c| c.to_ascii_lowercase()));
                        } else {
                            out.push_str(symbol);
                        }
                        rest = next;
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn level(id: u8, start: u32, format: &str, text: &str, extra: &str) -> String {
        format!("<w:lvl w:ilvl='{id}'><w:start w:val='{start}'/><w:numFmt w:val='{format}'/>{extra}<w:lvlText w:val='{text}'/></w:lvl>")
    }

    fn part(levels: &str, overrides: &str) -> String {
        format!(
            "<w:numbering xmlns:w='{W}'>
            <w:num w:numId='1'><w:abstractNumId w:val='0'/>{overrides}</w:num>
            <w:abstractNum w:abstractNumId='0'>{levels}</w:abstractNum>
            <w:num w:numId='2'><w:abstractNumId w:val='0'/></w:num>
        </w:numbering>"
        )
    }

    #[test]
    fn mixed_formats_use_each_referenced_level_and_preserve_literals() -> Result<()> {
        let levels = [
            level(0, 4, "upperRoman", "%1.", ""),
            level(1, 26, "lowerLetter", "%1.%2", ""),
            level(2, 944, "lowerRoman", "%1.%2(%3)", ""),
            level(3, 53, "upperLetter", "%4", ""),
            level(4, 0, "bullet", "◆", ""),
            level(5, 11, "decimal", "%5 %4 第%6章 %6%", ""),
        ]
        .concat();
        let mut plan = NumberingListPlan::parse(&part(&levels, ""))?;
        for (id, expected) in [
            (0, "IV."),
            (1, "IV.z"),
            (1, "IV.aa"),
            (1, "IV.bb"),
            (2, "IV.bb(cmxliv)"),
            (3, "AAA"),
            (4, "◆"),
            (4, "◆"),
            (5, "◆ AAA 第11章 11%"),
            (0, "V."),
            (1, "V.z"),
        ] {
            assert_eq!(plan.advance(1, id)?.text, expected);
        }
        Ok(())
    }

    #[test]
    fn overrides_are_local_and_restart_with_the_effective_start() -> Result<()> {
        let levels = level(0, 1, "decimal", "%1", "") + &level(1, 3, "decimal", "%1.%2", "");
        let replacement = level(1, 2, "upperLetter", "%1-%2", "");
        let changes = format!(
            "<w:lvlOverride w:ilvl='0'><w:startOverride w:val='7'/></w:lvlOverride>
            <w:lvlOverride w:ilvl='1'><w:startOverride w:val='4'/>{replacement}</w:lvlOverride>"
        );
        let mut plan = NumberingListPlan::parse(&part(&levels, &changes))?;
        for (num, id, expected) in [
            (1, 1, "7-D"),
            (2, 0, "1"),
            (1, 1, "7-E"),
            (2, 1, "1.3"),
            (1, 0, "7"),
            (1, 1, "7-D"),
            (2, 1, "1.4"),
            (1, 0, "8"),
            (1, 1, "8-D"),
        ] {
            assert_eq!(plan.advance(num, id)?.text, expected);
        }
        Ok(())
    }

    #[test]
    fn replacement_without_start_override_uses_its_own_defaults() -> Result<()> {
        let base = level(0, 10, "lowerRoman", "%1", "");
        let change = "<w:lvlOverride w:ilvl='0'><w:lvl w:ilvl='0'><w:lvlText w:val='(%1)'/></w:lvl></w:lvlOverride>";
        let xml = part(&base, change)
            .replace("w:", "p:")
            .replace("xmlns:w", "xmlns:p");
        let mut plan = NumberingListPlan::parse(&xml)?;
        assert_eq!(plan.advance(1, 0)?.text, "(0)");
        assert_eq!(plan.advance(1, 0)?.text, "(1)");
        assert_eq!(plan.advance(2, 0)?.text, "x");
        Ok(())
    }

    #[test]
    fn restart_selectors_use_one_based_ancestors_and_zero_disables_reset() -> Result<()> {
        let levels = [
            level(0, 1, "decimal", "%1", ""),
            level(1, 1, "decimal", "%2", ""),
            level(2, 5, "decimal", "%3", "<w:lvlRestart w:val='1'/>"),
            level(8, 2, "decimal", "%9", "<w:lvlRestart w:val='0'/>"),
        ]
        .concat();
        let mut plan = NumberingListPlan::parse(&part(&levels, ""))?;
        for (id, expected) in [(8, 2), (2, 5), (1, 1), (2, 6), (0, 1), (2, 5), (8, 3)] {
            assert_eq!(plan.advance(1, id)?.value, expected);
        }
        Ok(())
    }

    #[test]
    fn overflow_and_bad_lookups_do_not_change_state() -> Result<()> {
        let levels = level(0, u32::MAX, "decimal", "%1", "") + &level(1, 1, "decimal", "%2", "");
        let mut plan = NumberingListPlan::parse(&part(&levels, ""))?;
        assert_eq!(plan.advance(1, 0)?.text, "4294967295");
        assert_eq!(plan.advance(1, 1)?.value, 1);
        assert_eq!(plan.advance(1, 0), Err(Error::CounterOverflow));
        assert_eq!(plan.advance(1, 0), Err(Error::CounterOverflow));
        assert_eq!(plan.advance(7, 0), Err(Error::MissingNumId(7)));
        assert_eq!(plan.advance(1, 2), Err(Error::MissingLevel(2)));
        assert_eq!(plan.advance(1, 9), Err(Error::Invalid("ilvl")));
        assert_eq!(plan.advance(1, u8::MAX), Err(Error::Invalid("ilvl")));
        assert_eq!(plan.advance(1, 1)?.value, 2);
        Ok(())
    }

    #[test]
    fn failed_render_rolls_back_ancestor_advance_and_descendant_reset() -> Result<()> {
        let levels = level(0, 3999, "upperRoman", "%1", "") + &level(1, 1, "decimal", "%1.%2", "");
        let mut plan = NumberingListPlan::parse(&part(&levels, ""))?;
        assert_eq!(plan.advance(1, 0)?.text, "MMMCMXCIX");
        assert_eq!(plan.advance(1, 1)?.value, 1);
        assert_eq!(plan.advance(1, 0), Err(Error::Invalid("Roman counter")));
        assert_eq!(plan.advance(1, 1)?.text, "MMMCMXCIX.2");
        Ok(())
    }

    #[test]
    fn refuses_cycles_missing_references_and_invalid_depths() {
        for levels in [
            "<w:styleLink w:val='Loop'/><w:numStyleLink w:val='Loop'/>".into(),
            level(0, 1, "decimal", "%2", "") + &level(1, 1, "decimal", "%1", ""),
            level(1, 1, "decimal", "%1.%2", ""),
            level(1, 1, "decimal", "%2", "<w:lvlRestart w:val='2'/>"),
            level(9, 1, "decimal", "%9", ""),
            level(0, 1, "decimal", "%0", ""),
            level(0, 1, "decimal", "%10", ""),
            level(0, 1, "ordinal", "%1", ""),
            level(0, 1, "decimal", "%1", "<w:start w:val='3'/>"),
            level(0, 1, "decimal", "%1", "").repeat(2),
        ] {
            assert!(
                NumberingListPlan::parse(&part(&levels, "")).is_err(),
                "{levels}"
            );
        }
    }

    #[test]
    fn refuses_invalid_or_ambiguous_instances() {
        let base = level(0, 1, "decimal", "%1", "");
        let xml = part(&base, "");
        for bad in [
            xml.replace("w:numId='1'", ""),
            xml.replace("w:numId='1'", "w:numId='0'"),
            xml.replace("w:numId='1'", "w:numId='2'"),
            xml.replace("w:abstractNumId='0'", "w:abstractNumId='3'"),
            xml.replace("w:val='1'", "w:val='4294967296'"),
            xml.replace(W, "urn:other"),
            format!("<!DOCTYPE numbering>{xml}"),
        ] {
            assert!(NumberingListPlan::parse(&bad).is_err(), "{bad}");
        }
        for change in [
            "<w:lvlOverride w:ilvl='0'/>",
            "<w:lvlOverride w:ilvl='0'><w:lvl w:ilvl='1'/></w:lvlOverride>",
            "<w:lvlOverride w:ilvl='1'><w:startOverride w:val='2'/></w:lvlOverride>",
            "<w:lvlOverride w:ilvl='9'><w:startOverride w:val='2'/></w:lvlOverride>",
            "<w:lvlOverride w:ilvl='0'><w:lvl w:ilvl='0'/></w:lvlOverride><w:lvlOverride w:ilvl='0'><w:lvl w:ilvl='0'/></w:lvlOverride>",
        ] {
            assert!(NumberingListPlan::parse(&part(&base, change)).is_err(), "{change}");
        }
    }

    #[test]
    fn bounds_templates_and_rendered_labels_before_large_expansions() -> Result<()> {
        let text = "x".repeat(MAX_TEXT_BYTES + 1);
        let xml = part(&level(0, 1, "bullet", &text, ""), "");
        assert_eq!(
            NumberingListPlan::parse(&xml).err(),
            Some(Error::Limit("lvlText"))
        );
        let repeated = "%1".repeat(11);
        for (start, pattern) in [(u32::MAX, "%1"), (2600, repeated.as_str())] {
            let xml = part(&level(0, start, "lowerLetter", pattern, ""), "");
            let mut plan = NumberingListPlan::parse(&xml)?;
            assert_eq!(plan.advance(1, 0), Err(Error::Limit("label")));
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_00B0_0042),
            ..ProptestConfig::default()
        })]

        #[test]
        fn decimal_sequence_never_wraps(
            id in 0u8..=8,
            start in prop_oneof![any::<u32>(), (u32::MAX - 12)..=u32::MAX],
        ) {
            let pattern = format!("%{}", id + 1);
            let xml = part(&level(id, start, "decimal", &pattern, ""), "");
            let mut plan = NumberingListPlan::parse(&xml)?;
            for step in 0..16 {
                let expected = start.checked_add(step)
                    .map(|value| ListLabel { value, text: value.to_string() })
                    .ok_or(Error::CounterOverflow);
                prop_assert_eq!(plan.advance(1, id), expected);
            }
        }
    }
}
