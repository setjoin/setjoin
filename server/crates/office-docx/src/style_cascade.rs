//! Read-only cascade for a standalone WordprocessingML `styles.xml` part.
//!
//! The last declaration of each leaf wins, including an explicit off value.
//! This answers which declaration applies. For Word's style toggle evaluation
//! and direct formatting in a package, see [`crate::templates::Styles::resolve`].
//! Linked styles, next styles and conditional table rules do not participate.
//! The supported groups are `pPr`, `rPr`, `tblPr`, `trPr` and `tcPr`. Nested
//! formatting is limited to numbering, borders and cell margins.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::WML_NS as W;
pub use crate::templates::{Error, Kind};
use crate::templates::{Formatting, Style, Styles};

/// A missing key inherits. An explicit unset survives further inheritance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value<'a> {
    /// An XML value, with enabled on/off properties normalized to `"1"`.
    Set(&'a str),
    /// An off switch or an explicit removal such as `<w:u w:val="none"/>`.
    Unset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Property<'a> {
    pub value: Value<'a>,
    /// The defining style ID, or `None` for a document default.
    pub source: Option<&'a str>,
}

/// Keys use local names, e.g. `rPr.b`, `pPr.spacing.after`, `tblPr.tblW.w`.
/// The usual `w:val` attribute is implicit in a key.
pub type Properties<'a> = BTreeMap<&'a str, Property<'a>>;

/// An immutable sheet. All parent references are validated at parse time.
#[derive(Debug)]
pub struct StyleCascade(Styles);

impl StyleCascade {
    /// Parse UTF-8 XML, allowing forward references. Each chain may contain
    /// at most 32 styles including the requested style and its root.
    pub fn parse(xml: &str) -> Result<Self, Error> {
        let sheet = Self::definitions(xml, false)?;
        // Validate every component, even styles that no paragraph references.
        for (id, style) in &sheet.definitions {
            sheet.chain(style.kind, Some(id))?;
        }
        Ok(Self(sheet))
    }

    fn definitions(xml: &str, check_visibility: bool) -> Result<Styles, Error> {
        if xml.len() > crate::Limits::default().max_document_xml_bytes {
            return Err(Error::Limit("styles.xml"));
        }
        // Bound namespace expansion and attribute comparisons before parsing.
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
        let root = doc.root_element();
        if !root.has_tag_name((W, "styles")) {
            return Err(Error::Invalid("styles"));
        }
        if check_visibility {
            // Do not flatten unsupported conditional rules into a visible
            // result. Paragraph marks and historical properties are inert.
            for field in root.descendants().filter(Node::is_element) {
                if field.has_tag_name((W, "basedOn"))
                    && field
                        .parent_element()
                        .is_none_or(|p| !p.has_tag_name((W, "style")) || p.parent() != Some(root))
                {
                    return Err(Error::Invalid("visibility inheritance"));
                }
                if !field.has_tag_name((W, "vanish")) {
                    continue;
                }
                let owner = field
                    .parent_element()
                    .filter(|p| p.has_tag_name((W, "rPr")))
                    .and_then(|p| p.parent_element())
                    .ok_or(Error::Invalid("visibility context"))?;
                if !(owner.has_tag_name((W, "rPrChange"))
                    || owner.has_tag_name((W, "pPr"))
                    || (owner.has_tag_name((W, "style")) && owner.parent() == Some(root))
                    || (owner.has_tag_name((W, "rPrDefault"))
                        && owner.parent_element().is_some_and(|p| {
                            p.has_tag_name((W, "docDefaults")) && p.parent() == Some(root)
                        })))
                {
                    return Err(Error::Invalid("visibility context"));
                }
            }
        }
        let mut sheet = Styles::default();
        if let Some(defaults) = child(root, "docDefaults")? {
            for (wrapper, group) in [("pPrDefault", "pPr"), ("rPrDefault", "rPr")] {
                if let Some(container) = child(defaults, wrapper)? {
                    if let Some(node) = child(container, group)? {
                        read_group(node, &mut sheet.document_defaults)?;
                    }
                }
            }
        }
        for node in root.children().filter(|n| n.has_tag_name((W, "style"))) {
            if sheet.definitions.len() >= 4096 {
                return Err(Error::Limit("styles"));
            }
            read_style(node, &mut sheet)?;
        }
        Ok(sheet)
    }

    /// Apply document defaults, then ancestors in root-to-child order.
    /// Character styles inherit only run defaults. Passing `None` selects
    /// the kind's default style if one exists.
    /// An explicit ID never falls back to the default on a lookup error.
    pub fn resolve(&self, kind: Kind, id: Option<&str>) -> Result<Properties<'_>, Error> {
        let chain = self.0.chain(kind, id)?;
        let mut result = Properties::new();
        for (key, value) in &self.0.document_defaults {
            if kind != Kind::Character || key.starts_with("rPr.") {
                result.insert(key, property(key, value, None));
            }
        }
        for key in chain {
            let (source, style) =
                self.0
                    .definitions
                    .get_key_value(key)
                    .ok_or_else(|| Error::Missing {
                        kind: "style",
                        id: key.into(),
                    })?;
            for (name, value) in &style.properties {
                result.insert(name, property(name, value, Some(source)));
            }
        }
        Ok(result)
    }
}

/// A style's visibility contribution is the parity of enabled toggles in
/// its basedOn chain. The last-declaration API above cannot represent it.
/// Store one bit per style, never a copy of the inherited property set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Visibility {
    document: bool,
    defaults: BTreeMap<Kind, String>,
    toggles: BTreeMap<String, (Kind, bool)>,
}

impl Visibility {
    pub(crate) fn parse(bytes: Option<&[u8]>) -> Result<Self, &'static str> {
        let Some(bytes) = bytes else {
            return Ok(Self::default());
        };
        let xml = std::str::from_utf8(bytes).map_err(|_| "style encoding")?;
        if xml.contains('\0') {
            return Err("style encoding");
        }
        // An XML local name cannot be escaped. Leave unrelated styles opaque
        // in editors which do not otherwise interpret formatting.
        if !xml.contains("vanish") {
            return Ok(Self::default());
        }
        let sheet =
            StyleCascade::definitions(xml, true).map_err(|_| "invalid visibility styles")?;
        let enabled =
            |properties: &Formatting| properties.get("rPr.vanish").is_some_and(|v| v == "1");
        let mut toggles = BTreeMap::new();
        for (id, style) in &sheet.definitions {
            let mut toggle = false;
            let mut current = Some(style);
            let mut depth = 0;
            while let Some(ancestor) = current {
                depth += 1;
                if depth > crate::style_cascade_guard::MAX_DEPTH || ancestor.kind != style.kind {
                    return Err("invalid visibility inheritance");
                }
                toggle ^= enabled(&ancestor.properties);
                // A package may omit a base such as Normal. Stop there,
                // retaining every declared toggle and the document defaults.
                current = ancestor
                    .based_on
                    .as_ref()
                    .and_then(|key| sheet.definitions.get(key));
            }
            toggles.insert(id.clone(), (style.kind, toggle));
        }
        Ok(Self {
            document: enabled(&sheet.document_defaults),
            defaults: sheet.defaults,
            toggles,
        })
    }

    pub(crate) fn toggle(&self, kind: Kind, id: Option<&str>) -> Result<bool, &'static str> {
        let selected = id.or_else(|| self.defaults.get(&kind).map(String::as_str));
        match selected.and_then(|key| self.toggles.get(key)) {
            None => Ok(false),
            Some((actual, toggle)) if *actual == kind => Ok(*toggle),
            Some(_) => Err("invalid visibility style kind"),
        }
    }

    pub(crate) fn hidden(
        &self,
        paragraph: Option<&str>,
        character: Option<&str>,
        direct: Option<bool>,
        table_toggle: bool,
    ) -> Result<bool, &'static str> {
        let inherited = self.document
            ^ table_toggle
            ^ self.toggle(Kind::Paragraph, paragraph)?
            ^ self.toggle(Kind::Character, character)?;
        Ok(direct.unwrap_or(inherited))
    }
}

fn child<'a>(node: Node<'a, 'a>, name: &'static str) -> Result<Option<Node<'a, 'a>>, Error> {
    let mut matches = node.children().filter(|n| n.has_tag_name((W, name)));
    let first = matches.next();
    if matches.next().is_some() {
        return Err(Error::Invalid(name));
    }
    Ok(first)
}

fn identifier<'a>(node: Node<'a, '_>, name: &'static str) -> Result<&'a str, Error> {
    let id = node
        .attribute((W, name))
        .filter(|s| !s.trim().is_empty())
        .ok_or(Error::Invalid(name))?;
    if id.len() > 128 {
        return Err(Error::Limit("style id"));
    }
    Ok(id)
}

fn flag(value: &str) -> Result<bool, Error> {
    match value {
        "1" | "true" | "on" => Ok(true),
        "0" | "false" | "off" => Ok(false),
        _ => Err(Error::Invalid("boolean")),
    }
}

fn read_style(node: Node<'_, '_>, sheet: &mut Styles) -> Result<(), Error> {
    let id = identifier(node, "styleId")?;
    let kind = match node.attribute((W, "type")) {
        None | Some("paragraph") => Kind::Paragraph,
        Some("character") => Kind::Character,
        Some("table") => Kind::Table,
        Some("numbering") => Kind::Numbering,
        _ => return Err(Error::Invalid("style type")),
    };
    if flag(node.attribute((W, "default")).unwrap_or("0"))?
        && sheet.defaults.insert(kind, id.into()).is_some()
    {
        return Err(Error::Invalid("duplicate default"));
    }
    let based_on = child(node, "basedOn")?
        .map(|parent| identifier(parent, "val").map(String::from))
        .transpose()?;
    let mut properties = Formatting::new();
    for group in ["pPr", "rPr", "tblPr", "trPr", "tcPr"] {
        if let Some(container) = child(node, group)? {
            read_group(container, &mut properties)?;
        }
    }
    let style = Style {
        kind,
        based_on,
        link: None,
        next: None,
        properties,
    };
    if sheet.definitions.insert(id.into(), style).is_some() {
        return Err(Error::Invalid("duplicate style"));
    }
    Ok(())
}

fn read_group(node: Node<'_, '_>, out: &mut Formatting) -> Result<(), Error> {
    let group = node.tag_name().name();
    let mut seen = BTreeSet::new();
    for field in node
        .children()
        .filter(|n| n.tag_name().namespace() == Some(W))
    {
        let name = field.tag_name().name();
        if group == "rPr"
            && name == "vanish"
            && (field.has_children()
                || field
                    .attributes()
                    .any(|a| a.namespace() != Some(W) || a.name() != "val"))
        {
            return Err(Error::Invalid("vanish"));
        }
        if matches!(name, "pStyle" | "rStyle" | "tblStyle" | "sectPr" | "rPr") {
            continue;
        }
        if !seen.insert(name) {
            return Err(Error::Invalid("duplicate property"));
        }
        if matches!(
            name,
            "numPr" | "pBdr" | "tblBorders" | "tcBorders" | "tblCellMar" | "tcMar"
        ) {
            let prefix = format!("{group}.{name}");
            let mut parts = BTreeSet::new();
            for part in field
                .children()
                .filter(|n| n.tag_name().namespace() == Some(W))
            {
                if !parts.insert(part.tag_name().name()) {
                    return Err(Error::Invalid("duplicate property"));
                }
                read_leaf(part, &prefix, out)?;
            }
        } else if !field.children().any(|n| n.is_element()) {
            read_leaf(field, group, out)?;
        }
    }
    Ok(())
}

fn read_leaf(node: Node<'_, '_>, group: &str, out: &mut Formatting) -> Result<(), Error> {
    let name = node.tag_name().name();
    if name.contains('.') || name.len() > 128 {
        return Err(Error::Invalid("property name"));
    }
    let key = format!("{group}.{name}");
    if on_off(&key) {
        let enabled = flag(node.attribute((W, "val")).unwrap_or("1"))?;
        return insert(out, key, if enabled { "1" } else { "0" });
    }
    let mut attributes = node
        .attributes()
        .filter(|a| a.namespace() == Some(W))
        .peekable();
    if attributes.peek().is_none() {
        return insert(out, key, "1");
    }
    for attr in attributes {
        if attr.name().contains('.') || attr.name().len() > 128 || attr.value().len() > 4096 {
            return Err(Error::Invalid("property attribute"));
        }
        let path = if attr.name() == "val" {
            key.clone()
        } else {
            format!("{key}.{}", attr.name())
        };
        insert(out, path, attr.value())?;
    }
    Ok(())
}

fn insert(out: &mut Formatting, key: String, value: &str) -> Result<(), Error> {
    if out.len() >= 256 {
        return Err(Error::Limit("properties"));
    }
    if out.insert(key, value.into()).is_some() {
        return Err(Error::Invalid("duplicate property"));
    }
    Ok(())
}

fn on_off(key: &str) -> bool {
    matches!(
        key,
        "rPr.b"
            | "rPr.bCs"
            | "rPr.i"
            | "rPr.iCs"
            | "rPr.caps"
            | "rPr.smallCaps"
            | "rPr.strike"
            | "rPr.dstrike"
            | "rPr.outline"
            | "rPr.shadow"
            | "rPr.emboss"
            | "rPr.imprint"
            | "rPr.noProof"
            | "rPr.snapToGrid"
            | "rPr.vanish"
            | "rPr.webHidden"
            | "rPr.rtl"
            | "rPr.cs"
            | "rPr.specVanish"
            | "rPr.oMath"
            | "pPr.keepNext"
            | "pPr.keepLines"
            | "pPr.pageBreakBefore"
            | "pPr.widowControl"
            | "pPr.suppressLineNumbers"
            | "pPr.suppressAutoHyphens"
            | "pPr.kinsoku"
            | "pPr.wordWrap"
            | "pPr.overflowPunct"
            | "pPr.topLinePunct"
            | "pPr.autoSpaceDE"
            | "pPr.autoSpaceDN"
            | "pPr.bidi"
            | "pPr.adjustRightInd"
            | "pPr.contextualSpacing"
            | "pPr.snapToGrid"
            | "pPr.mirrorIndents"
            | "pPr.suppressOverlap"
            | "tblPr.bidiVisual"
            | "trPr.cantSplit"
            | "trPr.tblHeader"
            | "trPr.hidden"
            | "tcPr.noWrap"
            | "tcPr.tcFitText"
            | "tcPr.hideMark"
    )
}

fn property<'a>(key: &str, raw: &'a str, source: Option<&'a str>) -> Property<'a> {
    // Interpret removal tokens only for the corresponding property types.
    // For example, spacing or an outline level can legitimately be 0.
    let value = match raw {
        "0" if on_off(key) => Value::Unset,
        "none" if matches!(key, "rPr.u" | "rPr.highlight" | "rPr.em" | "rPr.effect") => {
            Value::Unset
        }
        "nil" if key.ends_with(".shd") => Value::Unset,
        "none" | "nil"
            if key == "rPr.bdr"
                || key.starts_with("pPr.pBdr.")
                || key.starts_with("tblPr.tblBorders.")
                || key.starts_with("tcPr.tcBorders.") =>
        {
            Value::Unset
        }
        _ => Value::Set(raw),
    };
    Property { value, source }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn parse(body: &str) -> Result<StyleCascade, Error> {
        StyleCascade::parse(&format!("<w:styles xmlns:w='{W}'>{body}</w:styles>"))
    }

    #[test]
    fn defaults_without_a_named_style_preserve_literal_values() -> Result<(), Error> {
        let sheet = parse(
            "<w:docDefaults>
                <w:rPrDefault><w:rPr><w:rFonts w:ascii='none'/></w:rPr></w:rPrDefault>
                <w:pPrDefault><w:pPr><w:outlineLvl w:val='0'/><w:keepNext w:val='0'/></w:pPr></w:pPrDefault>
             </w:docDefaults>",
        )?;
        let defaults = sheet.resolve(Kind::Paragraph, None)?;
        for (key, value) in [
            ("rPr.rFonts.ascii", Value::Set("none")),
            ("pPr.outlineLvl", Value::Set("0")),
            ("pPr.keepNext", Value::Unset),
        ] {
            assert_eq!(
                defaults.get(key),
                Some(&Property {
                    value,
                    source: None
                })
            );
        }
        Ok(())
    }

    #[test]
    fn forward_references_merge_individual_attributes_and_track_sources() -> Result<(), Error> {
        let sheet = parse(
            "<w:docDefaults>
                <w:rPrDefault><w:rPr><w:sz w:val='22'/></w:rPr></w:rPrDefault>
                <w:pPrDefault><w:pPr><w:spacing w:before='80' w:after='30'/></w:pPr></w:pPrDefault>
             </w:docDefaults>
             <w:style w:styleId='Child' w:type='paragraph'>
                <w:basedOn w:val='Middle'/><w:pPr><w:spacing w:after='0'/></w:pPr>
                <w:rPr><w:b/><w:color w:val='123456'/></w:rPr>
             </w:style>
             <w:style w:styleId='Middle'><w:basedOn w:val='Base'/>
                <w:pPr><w:spacing w:before='60'/></w:pPr>
             </w:style>
             <w:style w:styleId='Base' w:default='true'>
                <w:rPr><w:b/><w:i/><w:color w:val='auto'/></w:rPr>
             </w:style>",
        )?;
        let properties = sheet.resolve(Kind::Paragraph, Some("Child"))?;
        let expected = [
            ("pPr.spacing.after", "0", Some("Child")),
            ("pPr.spacing.before", "60", Some("Middle")),
            ("rPr.b", "1", Some("Child")),
            ("rPr.color", "123456", Some("Child")),
            ("rPr.i", "1", Some("Base")),
            ("rPr.sz", "22", None),
        ];
        assert_eq!(properties.len(), expected.len());
        for (name, value, source) in expected {
            assert_eq!(
                properties.get(name),
                Some(&Property {
                    value: Value::Set(value),
                    source
                })
            );
        }
        let default = sheet.resolve(Kind::Paragraph, None)?;
        assert_eq!(
            default.get("rPr.color").map(|p| p.value),
            Some(Value::Set("auto"))
        );
        assert_eq!(
            default.get("pPr.spacing.after").map(|p| p.value),
            Some(Value::Set("30"))
        );
        Ok(())
    }

    #[test]
    fn explicit_off_survives_omission_and_can_be_overridden() -> Result<(), Error> {
        for off in ["false", "off", "0"] {
            let sheet = parse(&format!(
                "<w:docDefaults>
                    <w:rPrDefault><w:rPr><w:b/><w:u w:val='single'/></w:rPr></w:rPrDefault>
                    <w:pPrDefault><w:pPr><w:keepNext/></w:pPr></w:pPrDefault>
                 </w:docDefaults>
                 <w:style w:type='character' w:styleId='Plain'>
                    <w:rPr><w:b w:val='{off}'/><w:u w:val='none'/></w:rPr>
                 </w:style>
                 <w:style w:type='character' w:styleId='Child' w:default='on'>
                    <w:basedOn w:val='Plain'/>
                 </w:style>
                 <w:style w:type='character' w:styleId='Strong'>
                    <w:basedOn w:val='Child'/><w:rPr><w:b w:val='on'/></w:rPr>
                 </w:style>"
            ))?;
            let plain = sheet.resolve(Kind::Character, None)?;
            for key in ["rPr.b", "rPr.u"] {
                assert_eq!(
                    plain.get(key),
                    Some(&Property {
                        value: Value::Unset,
                        source: Some("Plain")
                    })
                );
            }
            assert!(!plain.contains_key("rPr.i"));
            assert!(!plain.contains_key("pPr.keepNext"));
            let strong = sheet.resolve(Kind::Character, Some("Strong"))?;
            assert_eq!(strong.get("rPr.b").map(|p| p.value), Some(Value::Set("1")));
        }
        Ok(())
    }

    #[test]
    fn table_cascade_is_prefix_and_declaration_order_independent() -> Result<(), Error> {
        let base = "<w:style w:type='table' w:styleId='Grid'>
            <w:tblPr><w:tblW w:type='dxa' w:w='2000'/>
            <w:tblBorders><w:top w:val='single'/></w:tblBorders></w:tblPr>
            <w:trPr><w:tblHeader/></w:trPr><w:tcPr><w:noWrap/></w:tcPr>
            </w:style>";
        let leaf = "<w:style w:type='table' w:styleId='Wide'>
            <w:basedOn w:val='Grid'/><w:next w:val='Wide'/>
            <w:tblPr><w:tblW w:w='3000'/>
            <w:tblBorders><w:top w:val='nil'/></w:tblBorders></w:tblPr>
            <w:tcPr><w:noWrap w:val='0'/></w:tcPr></w:style>";
        let sheet = parse(&format!("{leaf}{base}"))?;
        let xml = format!("<x:styles xmlns:x='{W}'>{base}{leaf}</x:styles>").replace("w:", "x:");
        let reversed = StyleCascade::parse(&xml)?;
        let table = sheet.resolve(Kind::Table, Some("Wide"))?;
        assert_eq!(table, reversed.resolve(Kind::Table, Some("Wide"))?);
        for (key, value) in [
            ("tblPr.tblW.type", Value::Set("dxa")),
            ("tblPr.tblW.w", Value::Set("3000")),
            ("tblPr.tblBorders.top", Value::Unset),
            ("trPr.tblHeader", Value::Set("1")),
            ("tcPr.noWrap", Value::Unset),
        ] {
            assert_eq!(table.get(key).map(|p| p.value), Some(value));
        }
        Ok(())
    }

    #[test]
    fn rejects_self_and_disconnected_cycles() {
        for cycle in [
            "<w:style w:styleId='A'><w:basedOn w:val='A'/></w:style>",
            "<w:style w:styleId='A'><w:basedOn w:val='B'/></w:style>
             <w:style w:styleId='B'><w:basedOn w:val='C'/></w:style>
             <w:style w:styleId='C'><w:basedOn w:val='A'/></w:style>",
        ] {
            let body = format!("<w:style w:styleId='Normal' w:default='1'/>{cycle}");
            assert!(matches!(parse(&body), Err(Error::InheritanceCycle(id)) if id == "A"));
        }
    }

    #[test]
    fn accepts_32_styles_and_rejects_the_33rd() -> Result<(), Error> {
        let mut xml = String::from("<w:style w:styleId='0'><w:rPr><w:i/></w:rPr></w:style>");
        for (parent, id) in (0..31).zip(1..32) {
            xml.push_str(&format!(
                "<w:style w:styleId='{id}'><w:basedOn w:val='{parent}'/></w:style>"
            ));
        }
        let sheet = parse(&xml)?;
        let last = sheet.resolve(Kind::Paragraph, Some("31"))?;
        assert_eq!(last.get("rPr.i").and_then(|p| p.source), Some("0"));
        xml.push_str("<w:style w:styleId='32'><w:basedOn w:val='31'/></w:style>");
        assert!(matches!(parse(&xml), Err(Error::Limit("basedOn"))));
        Ok(())
    }

    #[test]
    fn rejects_missing_and_wrong_kind_in_parents_and_lookups() -> Result<(), Error> {
        let base = "<w:style w:styleId='Base' w:default='1'/>";
        let sheet = parse(base)?;
        assert!(matches!(
            sheet.resolve(Kind::Character, Some("Base")),
            Err(Error::Invalid("style kind"))
        ));
        assert!(matches!(
            sheet.resolve(Kind::Paragraph, Some("Unknown")),
            Err(Error::Missing { .. })
        ));
        let mismatch =
            "<w:style w:type='table' w:styleId='Grid'><w:basedOn w:val='Base'/></w:style>";
        assert!(matches!(
            parse(&format!("{base}{mismatch}")),
            Err(Error::Invalid("style kind"))
        ));
        assert!(matches!(parse(mismatch), Err(Error::Missing { id, .. }) if id == "Base"));
        Ok(())
    }

    #[test]
    fn rejects_malformed_or_ambiguous_definitions() {
        assert!(StyleCascade::parse("<styles/>").is_err());
        assert!(
            StyleCascade::parse(&format!("<!DOCTYPE styles><w:styles xmlns:w='{W}'/>")).is_err()
        );
        for body in [
            "<w:style>",
            "<w:style styleId='unqualified'/>",
            "<w:style w:styleId='A'/><w:style w:styleId='A'/>",
            "<w:style w:styleId='A' w:default='1'/><w:style w:styleId='B' w:default='on'/>",
            "<w:style w:styleId='A' w:type='unknown'/>",
            "<w:style w:styleId='A'><w:basedOn/></w:style>",
            "<w:style w:styleId='A'><w:basedOn w:val='A'/><w:basedOn w:val='B'/></w:style>",
            "<w:style w:styleId='A'><w:rPr><w:b w:val='invalid'/></w:rPr></w:style>",
            "<w:style w:styleId='A'><w:rPr><w:b/><w:b/></w:rPr></w:style>",
            "<w:style w:styleId='A'><w:pPr><w:spacing w:before='40'/><w:spacing w:after='60'/></w:pPr></w:style>",
            "<w:style w:styleId='A'><w:pPr><w:pBdr><w:top w:val='single'/><w:top w:sz='4'/></w:pBdr></w:pPr></w:style>",
            "<w:docDefaults/><w:docDefaults/>",
        ] {
            assert!(parse(body).is_err(), "{body}");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_00B0_0032),
            ..ProptestConfig::default()
        })]

        #[test]
        fn nearest_declaration_wins(chain in prop::collection::vec(prop::option::of(any::<bool>()), 1..=32)) {
            let mut body = String::new();
            let mut parent = String::new();
            for (id, declaration) in (1..).zip(&chain) {
                let run = match declaration {
                    None => "",
                    Some(true) => "<w:rPr><w:b/></w:rPr>",
                    Some(false) => "<w:rPr><w:b w:val='off'/></w:rPr>",
                };
                body.push_str(&format!("<w:style w:styleId='{id}'>{parent}{run}</w:style>"));
                parent = format!("<w:basedOn w:val='{id}'/>");
            }
            let sheet = parse(&body).expect("valid generated chain");
            let id = chain.len().to_string();
            let properties = sheet.resolve(Kind::Paragraph, Some(&id)).expect("known style");
            let expected = chain.iter().rev().flatten().next().map(|enabled| {
                if *enabled { Value::Set("1") } else { Value::Unset }
            });
            prop_assert_eq!(properties.get("rPr.b").map(|p| p.value), expected);
        }
    }
}
