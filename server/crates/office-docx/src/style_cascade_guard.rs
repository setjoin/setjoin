//! Strict, read-only admission and resolution for one UTF-8 `word/styles.xml`.
//!
//! Every component must be acyclic across basedOn, next and link together.
//! This deliberately refuses even a self-next or a reciprocal linked pair.
//! Only basedOn contributes formatting. The declaration and explicit-off
//! semantics are those of [crate::style_cascade], including document defaults.
//! No package is opened and no caller-visible state survives a refusal.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::WML_NS as W;
use crate::style_cascade::StyleCascade;
pub use crate::style_cascade::{Kind, Properties};
pub use crate::toc::MAX_XML_BYTES;

pub const MAX_STYLES: usize = 4096;
pub const MAX_STYLE_ID_BYTES: usize = 128;
/// Number of styles on any reference path, including both endpoints.
pub const MAX_DEPTH: usize = 32;
/// Conservative pre-parse budget, including namespace declarations and any
/// equal signs in attribute values, comments or the XML declaration.
pub const MAX_ATTRIBUTES: usize = 65_536;
pub const MAX_ATTRIBUTE_BYTES: usize = 4096;
pub const MAX_PROPERTIES_PER_STYLE: usize = 256;
/// Includes overridden declarations and defaults, charged before merging.
pub const MAX_CHAIN_PROPERTIES: usize = 1024;
/// Sum over every named style, charging shared ancestors on every use.
pub const MAX_EXPANDED_PROPERTIES: usize = 262_144;

const MAX_NODES: u32 = 262_144;
const MC: &str = "http://schemas.openxmlformats.org/markup-compatibility/2006";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid(&'static str),
    Limit(&'static str),
    DuplicateId,
    MissingTarget,
    Cycle,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX style cascade error {self:?}")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub styles: usize,
    pub max_inheritance_depth: usize,
    pub max_reference_depth: usize,
    /// Conservative work estimate. Each formatting element below a property
    /// group or docDefaults costs at least one unit, including containers.
    pub expanded_properties: usize,
}

#[derive(Debug)]
pub struct ResolvedStyle<'a> {
    pub kind: Kind,
    /// Root first, ending with the requested ID.
    pub chain: Vec<&'a str>,
    pub next: Option<&'a str>,
    pub link: Option<&'a str>,
    pub properties: Properties<'a>,
}

#[derive(Debug)]
struct Style {
    kind: Kind,
    based_on: Option<String>,
    next: Option<String>,
    link: Option<String>,
    properties: usize,
}

type Graph = BTreeMap<String, Style>;

#[derive(Debug)]
pub struct StyleCascadeGuard {
    styles: Graph,
    cascade: StyleCascade,
    report: Report,
}

/// Validate even unreferenced definitions. No partial report is returned.
pub fn validate(xml: &str) -> Result<Report> {
    Ok(StyleCascadeGuard::parse(xml)?.report())
}

impl StyleCascadeGuard {
    pub fn parse(xml: &str) -> Result<Self> {
        let (styles, defaults) = read_graph(xml)?;
        let report = check_paths(&styles, defaults)?;
        // The admission tree has been dropped. Reuse the existing parser for
        // property keys, flags, defaults, duplicate declarations and provenance.
        let cascade = StyleCascade::parse(xml).map_err(cascade_error)?;
        Ok(Self {
            styles,
            cascade,
            report,
        })
    }

    pub fn report(&self) -> Report {
        self.report
    }

    /// Look up a case-sensitive ID. The next and linked IDs are direct targets.
    pub fn resolve(&self, id: &str) -> Result<ResolvedStyle<'_>> {
        if id.len() > MAX_STYLE_ID_BYTES {
            return Err(Error::Limit("style id"));
        }
        let (key, style) = self.styles.get_key_value(id).ok_or(Error::MissingTarget)?;
        let mut chain = vec![key.as_str()];
        let mut parent = style.based_on.as_deref();
        while let Some(name) = parent {
            if chain.len() >= MAX_DEPTH {
                return Err(Error::Limit("depth"));
            }
            chain.push(name);
            parent = self
                .styles
                .get(name)
                .ok_or(Error::MissingTarget)?
                .based_on
                .as_deref();
        }
        chain.reverse();
        Ok(ResolvedStyle {
            kind: style.kind,
            chain,
            next: style.next.as_deref(),
            link: style.link.as_deref(),
            properties: self
                .cascade
                .resolve(style.kind, Some(key))
                .map_err(cascade_error)?,
        })
    }
}

fn cascade_error(error: crate::style_cascade::Error) -> Error {
    use crate::style_cascade::Error as Source;
    match error {
        Source::Invalid(what) => Error::Invalid(what),
        Source::Limit(what) => Error::Limit(what),
        Source::Missing { .. } => Error::MissingTarget,
        Source::InheritanceCycle(_) => Error::Cycle,
        _ => Error::Invalid("style sheet"),
    }
}

fn charge(total: usize, count: usize, limit: usize, what: &'static str) -> Result<usize> {
    total
        .checked_add(count)
        .filter(|&n| n <= limit)
        .ok_or(Error::Limit(what))
}

fn parse_xml(xml: &str) -> Result<Document<'_>> {
    if xml.len() > MAX_XML_BYTES {
        return Err(Error::Limit("XML bytes"));
    }
    // roxmltree reserves capacity from raw delimiter counts before checking
    // nodes_limit. Count even delimiters in comments and quoted values here.
    let max_nodes = usize::try_from(MAX_NODES).map_err(|_| Error::Limit("XML nodes"))?;
    if xml.matches('<').count() > max_nodes {
        return Err(Error::Limit("XML nodes"));
    }
    if xml.matches('=').count() > MAX_ATTRIBUTES || xml.matches("xmlns").count() > 256 {
        return Err(Error::Limit("XML attributes"));
    }
    for fragment in xml.split('<').skip(1) {
        let header = crate::model::tag_header(fragment).unwrap_or(fragment);
        if header.matches('=').count() > 128 {
            return Err(Error::Limit("tag attributes"));
        }
    }
    Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            ..Default::default()
        },
    )
    .map_err(|e| match e {
        roxmltree::Error::NodesLimitReached => Error::Limit("XML nodes"),
        _ => Error::Invalid("XML"),
    })
}

fn check_namespaces(node: Node<'_, '_>, root: Node<'_, '_>) -> Result<()> {
    if node.tag_name().namespace() != Some(W) {
        return Err(Error::Invalid("element namespace"));
    }
    // Namespace declarations are separate from ordinary attributes in roxmltree.
    let mut default_seen = false;
    for ns in node.namespaces() {
        if ns.uri().len() > MAX_ATTRIBUTE_BYTES || ns.name().is_some_and(|p| p.len() > 128) {
            return Err(Error::Limit("namespace token"));
        }
        match ns.name() {
            Some("xmlns") => return Err(Error::Invalid("reserved prefix")),
            Some(_) if ns.uri().is_empty() => return Err(Error::Invalid("empty namespace")),
            None if default_seen => return Err(Error::Invalid("duplicate namespace")),
            None => default_seen = true,
            _ => {}
        }
    }
    for attr in node.attributes() {
        if attr.name().len() > 128 || attr.value().len() > MAX_ATTRIBUTE_BYTES {
            return Err(Error::Limit("attribute token"));
        }
        if node == root && attr.namespace() == Some(MC) && attr.name() == "Ignorable" {
            for prefix in attr.value().split_ascii_whitespace() {
                if matches!(root.lookup_namespace_uri(Some(prefix)), None | Some(W)) {
                    return Err(Error::Invalid("ignorable prefix"));
                }
            }
        } else if attr.namespace() != Some(W) {
            return Err(Error::Invalid("attribute namespace"));
        }
    }
    Ok(())
}

fn read_graph(xml: &str) -> Result<(Graph, usize)> {
    let doc = parse_xml(xml)?;
    let root = doc.root_element();
    if !root.has_tag_name((W, "styles")) {
        return Err(Error::Invalid("styles"));
    }
    for node in doc.descendants() {
        if node.ancestors().nth(65).is_some() || node.tag_name().name().len() > 128 {
            return Err(Error::Limit("XML depth or name"));
        }
        if node.is_pi() || (node.is_text() && node.text().is_some_and(|s| !s.trim().is_empty())) {
            return Err(Error::Invalid("XML content"));
        }
        if !node.is_element() {
            continue;
        }
        check_namespaces(node, root)?;
        let parent = node.parent_element();
        match node.tag_name().name() {
            "styles" if node != root => return Err(Error::Invalid("nested styles")),
            "style" | "docDefaults" | "latentStyles" if parent != Some(root) => {
                return Err(Error::Invalid("style placement"));
            }
            "basedOn" | "next" | "link"
                if !parent.is_some_and(|p| p.has_tag_name((W, "style"))) =>
            {
                return Err(Error::Invalid("reference placement"));
            }
            _ => {}
        }
    }

    let mut styles = Graph::new();
    let mut defaults = None;
    let mut seen_latent = false;
    for node in root.children().filter(Node::is_element) {
        match node.tag_name().name() {
            "style" => {
                if styles.len() >= MAX_STYLES {
                    return Err(Error::Limit("styles"));
                }
                let id = identifier(node, "styleId")?;
                if styles.insert(id, read_style(node)?).is_some() {
                    return Err(Error::DuplicateId);
                }
            }
            "docDefaults" if defaults.is_some() => {
                return Err(Error::Invalid("duplicate docDefaults"))
            }
            "docDefaults" => defaults = Some(property_count(node)?),
            "latentStyles" if seen_latent => return Err(Error::Invalid("duplicate latentStyles")),
            "latentStyles" => seen_latent = true,
            _ => return Err(Error::Invalid("styles child")),
        }
    }
    Ok((styles, defaults.unwrap_or_default()))
}

fn identifier(node: Node<'_, '_>, name: &'static str) -> Result<String> {
    let id = node.attribute((W, name)).ok_or(Error::Invalid(name))?;
    if id.len() > MAX_STYLE_ID_BYTES {
        return Err(Error::Limit("style id"));
    }
    if !crate::model::is_attr_safe(id) || id.chars().any(char::is_control) {
        return Err(Error::Invalid(name));
    }
    Ok(id.to_owned())
}

// Count one unit per attribute, or one for an implicit switch like <w:b/>.
// Include nested and unsupported formatting so omission cannot evade the cap.
fn property_count(group: Node<'_, '_>) -> Result<usize> {
    let mut count = 0;
    for node in group.descendants().skip(1).filter(Node::is_element) {
        count = charge(
            count,
            node.attributes().len().max(1),
            MAX_PROPERTIES_PER_STYLE,
            "properties",
        )?;
    }
    Ok(count)
}

fn read_style(node: Node<'_, '_>) -> Result<Style> {
    let kind = match node.attribute((W, "type")) {
        Some("paragraph") | None => Kind::Paragraph,
        Some("character") => Kind::Character,
        Some("numbering") => Kind::Numbering,
        Some("table") => Kind::Table,
        _ => return Err(Error::Invalid("style type")),
    };
    let mut style = Style {
        kind,
        based_on: None,
        next: None,
        link: None,
        properties: 0,
    };
    for child in node.children().filter(Node::is_element) {
        let slot = match child.tag_name().name() {
            "basedOn" => &mut style.based_on,
            "next" => &mut style.next,
            "link" => &mut style.link,
            "pPr" | "rPr" | "tblPr" | "trPr" | "tcPr" | "tblStylePr" => {
                style.properties = charge(
                    style.properties,
                    property_count(child)?,
                    MAX_PROPERTIES_PER_STYLE,
                    "properties",
                )?;
                continue;
            }
            "name" | "aliases" | "autoRedefine" | "hidden" | "uiPriority" | "semiHidden"
            | "unhideWhenUsed" | "qFormat" | "locked" | "personal" | "personalCompose"
            | "personalReply" | "rsid"
                if !child.children().any(|c| c.is_element()) =>
            {
                continue
            }
            _ => return Err(Error::Invalid("style child")),
        };
        if slot.is_some()
            || child.attributes().len() != 1
            || child.children().any(|n| n.is_element())
        {
            return Err(Error::Invalid("style reference"));
        }
        *slot = Some(identifier(child, "val")?);
    }
    Ok(style)
}

#[derive(Default)]
struct Path {
    references: usize,
    inheritance: usize,
    properties: usize,
}

enum Relation {
    BasedOn,
    Next,
    Link,
}

// Iterative postorder. Each completed style caches its longest suffix and
// property charge. A diamond cannot multiply work or hide a longer path.
fn check_paths(styles: &Graph, defaults: usize) -> Result<Report> {
    let mut report = Report {
        styles: styles.len(),
        ..Report::default()
    };
    let mut done = BTreeMap::<&str, Path>::new();
    let mut stack = Vec::new();
    for id in styles.keys() {
        if done.contains_key(id.as_str()) {
            continue;
        }
        stack.push(id.as_str());
        'visit: while let Some(&current) = stack.last() {
            let style = styles.get(current).ok_or(Error::MissingTarget)?;
            let mut path = Path {
                properties: defaults,
                ..Path::default()
            };
            for (relation, target) in [
                (Relation::BasedOn, style.based_on.as_deref()),
                (Relation::Next, style.next.as_deref()),
                (Relation::Link, style.link.as_deref()),
            ] {
                let Some(target) = target else { continue };
                let kind = styles.get(target).ok_or(Error::MissingTarget)?.kind;
                let valid = match relation {
                    Relation::BasedOn => kind == style.kind,
                    Relation::Next => kind == Kind::Paragraph && style.kind == Kind::Paragraph,
                    Relation::Link => matches!(
                        (style.kind, kind),
                        (Kind::Paragraph, Kind::Character) | (Kind::Character, Kind::Paragraph)
                    ),
                };
                if !valid {
                    return Err(Error::Invalid("reference kind"));
                }
                let Some(suffix) = done.get(target) else {
                    if stack.contains(&target) {
                        return Err(Error::Cycle);
                    }
                    if stack.len() >= MAX_DEPTH {
                        return Err(Error::Limit("depth"));
                    }
                    stack.push(target);
                    continue 'visit;
                };
                path.references = path.references.max(suffix.references);
                if matches!(relation, Relation::BasedOn) {
                    path.inheritance = suffix.inheritance;
                    path.properties = suffix.properties;
                }
            }
            path.references = charge(path.references, 1, MAX_DEPTH, "depth")?;
            path.inheritance = charge(path.inheritance, 1, MAX_DEPTH, "depth")?;
            path.properties = charge(
                path.properties,
                style.properties,
                MAX_CHAIN_PROPERTIES,
                "chain properties",
            )?;
            report.max_reference_depth = report.max_reference_depth.max(path.references);
            report.max_inheritance_depth = report.max_inheritance_depth.max(path.inheritance);
            report.expanded_properties = charge(
                report.expanded_properties,
                path.properties,
                MAX_EXPANDED_PROPERTIES,
                "expanded properties",
            )?;
            done.insert(current, path);
            stack.pop();
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::style_cascade::Value;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn sheet(body: &str) -> String {
        format!("<w:styles xmlns:w='{W}'>{body}</w:styles>")
    }

    fn style(id: &str, content: &str) -> String {
        format!("<w:style w:styleId='{id}'>{content}</w:style>")
    }

    fn edge(from: &str, relation: &str, to: &str) -> String {
        style(from, &format!("<w:{relation} w:val='{to}'/>"))
    }

    #[test]
    fn resolves_forward_diamond_without_inheriting_next_or_link() -> Result<()> {
        let xml = sheet(
            "<w:docDefaults><w:rPrDefault><w:rPr><w:sz w:val='22'/></w:rPr></w:rPrDefault></w:docDefaults>
             <w:style w:styleId='Title'>
               <w:basedOn w:val='Body'/><w:next w:val='After'/><w:link w:val='Em'/>
               <w:rPr><w:b w:val='off'/></w:rPr>
             </w:style>
             <w:style w:styleId='After'><w:basedOn w:val='Body'/><w:rPr><w:i/></w:rPr></w:style>
             <w:style w:styleId='Em' w:type='character'><w:rPr><w:vanish/></w:rPr></w:style>
             <w:style w:styleId='Body'><w:basedOn w:val='Base'/><w:rPr><w:b/></w:rPr></w:style>
             <w:style w:styleId='Base'><w:rPr><w:color w:val='123456'/></w:rPr></w:style>",
        ).replace("xmlns:w", "xmlns:x").replace("w:", "x:");
        let guard = StyleCascadeGuard::parse(&xml)?;
        assert_eq!(guard.report().styles, 5);
        assert_eq!(guard.report().max_inheritance_depth, 3);
        assert_eq!(guard.report().max_reference_depth, 4);
        let title = guard.resolve("Title")?;
        assert_eq!(title.chain, ["Base", "Body", "Title"]);
        assert_eq!(title.next, Some("After"));
        assert_eq!(title.link, Some("Em"));
        assert_eq!(title.properties.len(), 3);
        assert_eq!(
            title.properties.get("rPr.b").map(|p| p.value),
            Some(Value::Unset)
        );
        assert_eq!(
            title.properties.get("rPr.color").and_then(|p| p.source),
            Some("Base")
        );
        assert_eq!(
            title.properties.get("rPr.sz").map(|p| p.value),
            Some(Value::Set("22"))
        );
        assert!(matches!(guard.resolve("title"), Err(Error::MissingTarget)));
        Ok(())
    }

    #[test]
    fn graph_rejects_repeated_defaults_and_latent_styles_even_when_empty() -> Result<()> {
        read_graph(&sheet("<w:docDefaults/><w:latentStyles/>"))?;
        for tag in ["docDefaults", "latentStyles"] {
            let xml = sheet(&format!("<w:{tag}/><w:style w:styleId='A'/><w:{tag}/>"));
            assert!(matches!(read_graph(&xml), Err(Error::Invalid(_))));
        }
        Ok(())
    }

    #[test]
    fn rejects_disconnected_self_mixed_and_reciprocal_cycles() {
        for cycle in [
            edge("A", "basedOn", "A"),
            edge("A", "next", "A"),
            edge("A", "basedOn", "B") + &edge("B", "next", "A"),
            edge("A", "link", "B")
                + "<w:style w:styleId='B' w:type='character'><w:link w:val='A'/></w:style>",
        ] {
            assert_eq!(
                validate(&sheet(&(style("0", "") + &cycle))),
                Err(Error::Cycle)
            );
        }
    }

    #[test]
    fn all_references_require_one_well_formed_existing_target() {
        for relation in ["basedOn", "link", "next"] {
            let single = edge("A", relation, "missing");
            assert_eq!(validate(&sheet(&single)), Err(Error::MissingTarget));
            for value in ["", " ", " A", "A&#xA;", "A "] {
                assert!(matches!(
                    validate(&sheet(&edge("A", relation, value))),
                    Err(Error::Invalid("val"))
                ));
            }
            let duplicate = format!("<w:{relation} w:val='B'/>").repeat(2);
            assert_eq!(
                validate(&sheet(&style("A", &duplicate))),
                Err(Error::Invalid("style reference"))
            );
        }
        for body in [
            edge("A", "link", "B") + &style("B", ""),
            edge("A", "next", "B") + "<w:style w:styleId='B' w:type='character'/>",
            edge("A", "basedOn", "B") + "<w:style w:styleId='B' w:type='table'/>",
        ] {
            assert_eq!(
                validate(&sheet(&body)),
                Err(Error::Invalid("reference kind"))
            );
        }
    }

    #[test]
    fn xml_namespace_and_placement_errors_fail_closed() {
        for xml in [
            "<styles/>",
            "<w:styles/>",
            "<w:styles xmlns:w='urn:wrong'/>",
            "<w:styles>",
            &format!("<!DOCTYPE styles><w:styles xmlns:w='{W}'/>"),
            &format!("<w:styles xmlns:w='{W}' xmlns:mc='{MC}' mc:Ignorable='unknown'/>"),
            &format!("<w:styles xmlns:w='{W}' xmlns:z=''/>"),
            &format!("<w:styles xmlns:w='{W}' xmlns='urn:x' xmlns='urn:y'/>"),
            &format!("<w:styles xmlns:w='{W}' xmlns:xmlns='urn:x'/>"),
        ] {
            assert!(validate(xml).is_err());
        }
        for body in [
            "<?not-allowed?>",
            "text",
            "<w:style/>",
            "<w:style styleId='A'/>",
            "<w:style w:styleId='A' w:styleId='B'/>",
            "<w:style w:styleId='A'><w:next/></w:style>",
            "<w:style w:styleId='A'><w:basedOn w:val='A'><w:b/></w:basedOn></w:style>",
            "<w:style w:styleId='A'><w:link xmlns:w='urn:wrong' w:val='A'/></w:style>",
            "<w:style xmlns:f='urn:foreign' w:styleId='A' f:styleId='B'/>",
            "<w:style w:styleId='A'><w:rPr><w:next w:val='A'/></w:rPr></w:style>",
            "<w:docDefaults><w:style w:styleId='A'/></w:docDefaults>",
            "<w:style w:styleId='A'><w:rPr><w:b/><w:b/></w:rPr></w:style>",
        ] {
            assert!(validate(&sheet(body)).is_err(), "{body}");
        }
        let duplicate = style("A", "") + &style("&#65;", "");
        assert_eq!(validate(&sheet(&duplicate)), Err(Error::DuplicateId));
    }

    #[test]
    fn depth_cap_applies_to_active_stack_and_cached_suffixes() -> Result<()> {
        for relation in ["basedOn", "next"] {
            // IDs are visited in key order. Start either at the root or at
            // the last descendant to exercise both paths to the cap.
            for root_first in [false, true] {
                let key = |i: usize| {
                    let n = if root_first { i } else { MAX_DEPTH - i };
                    format!("{n:03}")
                };
                let mut body = style(&key(0), "");
                for i in 1..MAX_DEPTH {
                    body.push_str(&edge(&key(i), relation, &key(i - 1)));
                }
                assert_eq!(validate(&sheet(&body))?.max_reference_depth, MAX_DEPTH);
                body.push_str(&edge(&key(MAX_DEPTH), relation, &key(MAX_DEPTH - 1)));
                assert_eq!(validate(&sheet(&body)), Err(Error::Limit("depth")));
            }
        }
        Ok(())
    }

    fn fields(n: usize) -> String {
        let leaves: String = (0..n).map(|i| format!("<w:f{i}/>")).collect();
        format!("<w:rPr>{leaves}</w:rPr>")
    }

    #[test]
    fn counts_overrides_and_implicit_properties_before_merging() -> Result<()> {
        let full = fields(MAX_PROPERTIES_PER_STYLE);
        let mut body = style("0", &full);
        for id in 1..4 {
            body.push_str(&style(
                &id.to_string(),
                &format!("<w:basedOn w:val='{}'/>{full}", id - 1),
            ));
        }
        validate(&sheet(&body))?;
        body.push_str(&style("4", "<w:basedOn w:val='3'/><w:rPr><w:b/></w:rPr>"));
        assert_eq!(
            validate(&sheet(&body)),
            Err(Error::Limit("chain properties"))
        );
        let excess = full + "<w:pPr><w:keepNext/></w:pPr>";
        assert_eq!(
            validate(&sheet(&style("X", &excess))),
            Err(Error::Limit("properties"))
        );
        Ok(())
    }

    #[test]
    fn compound_attributes_and_defaults_consume_the_chain_budget() -> Result<()> {
        let attrs: String = (0..128).map(|i| format!(" w:a{i}='1'")).collect();
        let full = format!("<w:rPr><w:one{attrs}/><w:two{attrs}/></w:rPr>");
        let base = style("Base", &full);
        assert_eq!(
            validate(&sheet(&base))?.expanded_properties,
            MAX_PROPERTIES_PER_STYLE
        );
        let excess = full + "<w:pPr><w:spacing w:before='20'/></w:pPr>";
        assert_eq!(
            validate(&sheet(&style("A", &excess))),
            Err(Error::Limit("properties"))
        );

        let mut body = base;
        let mut parent = String::from("Base");
        for i in 1..MAX_CHAIN_PROPERTIES / MAX_PROPERTIES_PER_STYLE {
            let id = i.to_string();
            let content = format!(
                "<w:basedOn w:val='{parent}'/>{}",
                fields(MAX_PROPERTIES_PER_STYLE)
            );
            body.push_str(&style(&id, &content));
            parent = id;
        }
        validate(&sheet(&body))?;
        let defaults =
            "<w:docDefaults><w:rPrDefault><w:rPr><w:i/></w:rPr></w:rPrDefault></w:docDefaults>";
        assert_eq!(
            validate(&sheet(&format!("{defaults}{body}"))),
            Err(Error::Limit("chain properties"))
        );
        Ok(())
    }

    #[test]
    fn shared_parent_is_charged_again_for_each_child() -> Result<()> {
        let mut body = style("Base", &fields(MAX_PROPERTIES_PER_STYLE));
        for i in 1..MAX_EXPANDED_PROPERTIES / MAX_PROPERTIES_PER_STYLE {
            body.push_str(&edge(&i.to_string(), "basedOn", "Base"));
        }
        assert_eq!(
            validate(&sheet(&body))?.expanded_properties,
            MAX_EXPANDED_PROPERTIES
        );
        body.push_str(&edge("Extra", "basedOn", "Base"));
        assert_eq!(
            validate(&sheet(&body)),
            Err(Error::Limit("expanded properties"))
        );
        Ok(())
    }

    #[test]
    fn style_count_ids_xml_and_attribute_budgets() -> Result<()> {
        let mut body: String = (0..MAX_STYLES).map(|i| style(&i.to_string(), "")).collect();
        assert_eq!(validate(&sheet(&body))?.styles, MAX_STYLES);
        body.push_str(&style("Extra", ""));
        assert_eq!(validate(&sheet(&body)), Err(Error::Limit("styles")));
        let id = "x".repeat(MAX_STYLE_ID_BYTES);
        validate(&sheet(&style(&id, "")))?;
        assert_eq!(
            validate(&sheet(&style(&(id + "x"), ""))),
            Err(Error::Limit("style id"))
        );
        assert_eq!(
            validate(&" ".repeat(MAX_XML_BYTES + 1)),
            Err(Error::Limit("XML bytes"))
        );
        let deep = "<w:x>".repeat(65) + &"</w:x>".repeat(65);
        assert_eq!(
            validate(&sheet(&deep)),
            Err(Error::Limit("XML depth or name"))
        );
        let attrs: String = (0..129).map(|i| format!(" w:a{i}='x'")).collect();
        assert_eq!(
            validate(&sheet(&format!("<w:latentStyles{attrs}/>"))),
            Err(Error::Limit("tag attributes"))
        );
        let large = format!(
            "<w:latentStyles w:a='{}'/>",
            "x".repeat(MAX_ATTRIBUTE_BYTES + 1)
        );
        assert_eq!(
            validate(&sheet(&large)),
            Err(Error::Limit("attribute token"))
        );
        // The root namespace consumes one slot in the raw attribute budget.
        let entry = "<w:lsdException w:name='x'/>";
        let mut many = entry.repeat(MAX_ATTRIBUTES - 1);
        validate(&sheet(&format!("<w:latentStyles>{many}</w:latentStyles>")))?;
        many.push_str(entry);
        assert_eq!(
            validate(&sheet(&format!("<w:latentStyles>{many}</w:latentStyles>"))),
            Err(Error::Limit("XML attributes"))
        );
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_00B0_0033),
            ..ProptestConfig::default()
        })]

        #[test]
        fn mixed_paths_are_order_independent(edges in prop::collection::vec(any::<bool>(), 1..MAX_DEPTH)) {
            let mut body = String::new();
            for (i, inherit) in edges.iter().enumerate() {
                body.push_str(&edge(&i.to_string(), if *inherit { "basedOn" } else { "next" }, &(i+1).to_string()));
            }
            let end = edges.len().to_string();
            let last = style(&end, "");
            let forward = validate(&sheet(&format!("{body}{last}")));
            let reverse = validate(&sheet(&format!("{last}{body}")));
            prop_assert_eq!(forward, reverse);
            prop_assert_eq!(forward.map(|r| r.max_reference_depth), Ok(edges.len()+1));
            body.push_str(&edge(&end, "next", "0"));
            prop_assert_eq!(validate(&sheet(&body)), Err(Error::Cycle));
        }
    }
}
