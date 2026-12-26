//! Bounded, namespace-free location paths over a local XML document.

use roxmltree::{Document, Node, ParsingOptions};

use super::{EvalContext, Value, MAX_TEXT_UNITS};
use crate::value::is_xml_safe_text;

const MAX_PATH_BYTES: usize = 1024;
const MAX_STEPS: usize = 32;
const MAX_NODES: u32 = 4096;
const MAX_DEPTH: usize = 64;
const MAX_RESULT_VISITS: usize = 65_536;

/// roxmltree recurses into open elements before it can hit the node limit.
/// Bound that recursion iteratively, skipping opaque sections and quoted
/// attribute values. The parser still validates all names and structure.
fn check_depth(mut xml: &str) -> Option<()> {
    let mut depth = 0usize;
    while let Some((_, tag)) = xml.split_once('<') {
        if let Some(comment) = tag.strip_prefix("!--") {
            xml = comment.split_once("-->")?.1;
        } else if let Some(data) = tag.strip_prefix("![CDATA[") {
            xml = data.split_once("]]>")?.1;
        } else if let Some(pi) = tag.strip_prefix('?') {
            xml = pi.split_once("?>")?.1;
        } else {
            let mut quote = None;
            let end = tag.find(|ch| match (quote, ch) {
                (_, '<') | (None, '>') => true,
                (None, '"' | '\'') => {
                    quote = Some(ch);
                    false
                }
                (Some(q), _) if q == ch => {
                    quote = None;
                    false
                }
                _ => false,
            })?;
            let (body, rest) = tag.split_at(end);
            xml = rest.strip_prefix('>')?;
            if body.starts_with('/') {
                depth = depth.checked_sub(1)?;
            } else if body.starts_with('!') || depth >= MAX_DEPTH {
                return None;
            } else if !body.ends_with('/') {
                depth += 1;
            }
        }
    }
    (depth == 0).then_some(())
}

struct Path<'a>(&'a str);

impl<'a> Path<'a> {
    fn eat(&mut self, token: &str) -> bool {
        if let Some(rest) = self.0.strip_prefix(token) {
            self.0 = rest;
            true
        } else {
            false
        }
    }

    fn name(&mut self) -> Option<&'a str> {
        let first = self.0.as_bytes().first()?;
        if !first.is_ascii_alphabetic() && *first != b'_' {
            return None;
        }
        let len = self
            .0
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            .count();
        let (name, rest) = self.0.split_at(len);
        self.0 = rest;
        Some(name)
    }

    fn attribute_test(&mut self) -> Option<(&'a str, &'a str)> {
        let name = self.name()?;
        self.0 = self.0.trim_start().strip_prefix('=')?.trim_start();
        let quote = self.0.chars().next()?;
        if !matches!(quote, '\'' | '"') {
            return None;
        }
        let (literal, rest) = self.0.strip_prefix(quote)?.split_once(quote)?;
        self.0 = rest.trim_start().strip_prefix(']')?;
        Some((name, literal))
    }

    fn position(&mut self) -> Option<usize> {
        let (digits, rest) = self.0.split_once(']')?;
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        self.0 = rest;
        digits.parse::<usize>().ok()?.checked_sub(1)
    }
}

/// Expand the descendant-or-self axis once per subtree. Sorted contexts
/// can overlap, e.g. //section//item with nested sections.
fn expand<'a, 'input>(nodes: Vec<Node<'a, 'input>>) -> Vec<Node<'a, 'input>> {
    let mut expanded = Vec::new();
    for node in nodes {
        if expanded.last().is_none_or(|last| *last < node) {
            expanded.extend(node.descendants());
        }
    }
    expanded
}

pub(super) fn filter(xml: &str, path: &str, ctx: &mut EvalContext<'_>) -> Option<Value> {
    if xml.len() > MAX_TEXT_UNITS
        || path.len() > MAX_PATH_BYTES
        || !ctx.charge_text(xml)
        || !ctx.charge_text(path)
        || xml.contains("<!DOCTYPE")
        || xml.contains("<!ENTITY")
    {
        return None;
    }
    check_depth(xml)?;
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            entity_resolver: None,
        },
    )
    .ok()?;
    if doc.descendants().any(|n| {
        n.tag_name().namespace().is_some() || n.attributes().any(|a| a.namespace().is_some())
    }) {
        return None;
    }

    let mut path = Path(path.trim());
    let absolute = path.0.starts_with('/');
    let mut nodes = vec![if absolute {
        doc.root()
    } else {
        doc.root_element()
    }];
    if path.0.starts_with("./") {
        path.eat(".");
    }
    for step in 0..MAX_STEPS {
        // A step examines at most the whole document, including attributes.
        if !ctx.charge(xml.len()) {
            return None;
        }
        if path.eat("//") {
            nodes = expand(nodes);
        } else if !path.eat("/") && step != 0 {
            return None;
        }
        if path.eat("@") {
            let attribute = path.name()?;
            if !path.0.is_empty() {
                return None;
            }
            return output(
                nodes
                    .iter()
                    .filter_map(|n| n.attribute(attribute))
                    .map(str::to_owned),
                ctx,
            );
        }

        let text = path.eat("text()");
        let name = if text || path.eat("*") {
            None
        } else {
            Some(path.name()?)
        };
        let test = if !text && path.eat("[@") {
            Some(path.attribute_test()?)
        } else {
            None
        };
        let position = if path.eat("[") {
            Some(path.position()?)
        } else {
            None
        };
        let mut selected = Vec::new();
        for parent in nodes {
            let mut children = parent.children().filter(|n| {
                if text {
                    return n.is_text();
                }
                n.is_element()
                    && name.is_none_or(|tag| n.has_tag_name(tag))
                    && test.is_none_or(|(attr, value)| n.attribute(attr) == Some(value))
            });
            if let Some(index) = position {
                selected.extend(children.nth(index));
            } else {
                selected.extend(children);
            }
        }
        if selected.is_empty() {
            return None;
        }
        // Parents may themselves be ancestors of other parents.
        selected.sort_unstable();
        if path.0.is_empty() {
            return string_values(selected, ctx);
        }
        if text {
            return None;
        }
        nodes = selected;
    }
    None
}

fn string_values(nodes: Vec<Node<'_, '_>>, ctx: &mut EvalContext<'_>) -> Option<Value> {
    // Nested matches can repeat the same text and traversal many times.
    let mut values = Vec::with_capacity(nodes.len());
    let mut visits = MAX_RESULT_VISITS;
    let mut bytes = MAX_TEXT_UNITS;
    for node in nodes {
        let mut value = String::new();
        let count = node.descendants().len();
        visits = visits.checked_sub(count)?;
        if !ctx.charge(count) {
            return None;
        }
        for part in node
            .descendants()
            .filter(Node::is_text)
            .filter_map(|n| n.text())
        {
            bytes = bytes.checked_sub(part.len())?;
            value.push_str(part);
        }
        values.push(value);
    }
    output(values, ctx)
}

fn output(values: impl IntoIterator<Item = String>, ctx: &mut EvalContext<'_>) -> Option<Value> {
    let mut items = Vec::new();
    for value in values {
        if !ctx.charge_text(&value) || !is_xml_safe_text(&value) {
            return None;
        }
        items.push(Value::Text(value));
    }
    match items.len() {
        0 => None,
        1 => items.pop(),
        rows if ctx.charge_range_elements(rows) => Some(Value::Array {
            rows,
            cols: 1,
            values: items,
            origin: None,
        }),
        _ => None,
    }
}
