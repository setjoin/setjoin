//! Bounded XML admission for EWS. Resolve names by namespace, including the
//! default namespace used by Exchange, before inspecting direct children.
use setjoin_identity::saml_acs::xml;
use std::collections::HashMap;

const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const MESSAGES: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
const TYPES: &str = "http://schemas.microsoft.com/exchange/services/2006/types";

pub(super) struct Element {
    pub name: String,
    attrs: HashMap<String, String>,
    text: String,
    pub children: Vec<Element>,
}

impl Element {
    pub fn optional_attr(&self, name: &str) -> Option<&str> {
        self.attrs.get(name).map(String::as_str)
    }

    pub fn attr(&self, name: &str) -> Result<&str, String> {
        self.optional_attr(name)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("missing EWS {name} attribute"))
    }

    pub fn optional(&self, name: &str) -> Result<Option<&Self>, String> {
        let mut fields = self.children.iter().filter(|n| n.name == name);
        let field = fields.next();
        if fields.next().is_some() {
            return Err(format!("duplicate EWS {name}"));
        }
        Ok(field)
    }

    pub fn child(&self, name: &str) -> Result<&Self, String> {
        self.optional(name)?
            .ok_or_else(|| format!("missing EWS {name}"))
    }

    fn into_child(self, name: &str) -> Result<Self, String> {
        let mut matches = self.children.into_iter().filter(|n| n.name == name);
        let child = matches
            .next()
            .ok_or_else(|| format!("missing EWS {name}"))?;
        if matches.next().is_some() {
            return Err(format!("duplicate EWS {name}"));
        }
        Ok(child)
    }

    pub fn scalar(&self) -> Result<&str, String> {
        if !self.children.is_empty() || self.text.trim().is_empty() {
            return Err(format!("invalid EWS {}", self.name));
        }
        Ok(&self.text)
    }

    pub fn value(&self, name: &str) -> Result<&str, String> {
        self.child(name)?.scalar()
    }

    pub fn success(&self) -> Result<(), String> {
        if self.attr("ResponseClass")? != "Success" || self.value("m:ResponseCode")? != "NoError" {
            return Err("EWS operation failed".into());
        }
        Ok(())
    }
}

// The shared parser bounds XML structure to 1 MiB. Keep long base64 text
// outside that budget, still under the transport's 16 MiB ceiling. Restore
// only an exact text-node position within MimeContent, never a wire token.
fn compact(input: &str) -> (String, HashMap<usize, &str>) {
    let mut output = String::new();
    let mut payloads = HashMap::new();
    let mut after_tag = false;
    for part in input.split_inclusive(['<', '>']) {
        if after_tag && part.len() > 8192 && part.ends_with('<') {
            let data = &part[..part.len() - 1];
            if data.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'+' | b'/' | b'=' | b' ' | b'\r' | b'\n' | b'\t')
            }) {
                payloads.insert(output.len(), data);
                output.push_str("x<");
                after_tag = false;
                continue;
            }
        }
        output.push_str(part);
        after_tag = part.ends_with('>');
    }
    (output, payloads)
}

fn envelope(input: &str) -> Result<Element, String> {
    let compacted;
    let mut payloads = HashMap::new();
    let source = if input.len() > xml::MAX_XML {
        (compacted, payloads) = compact(input);
        &compacted
    } else {
        input
    };
    let doc = xml::parse(source).map_err(|_| "invalid EWS XML")?;
    xml::refuse_comments(&doc).map_err(|_| "unsupported EWS XML markup")?;
    let mut nodes = HashMap::new();
    for node in doc.descendants().rev().filter(|n| n.is_element()) {
        let prefix = match node.tag_name().namespace() {
            Some(SOAP) => "s",
            Some(MESSAGES) => "m",
            Some(TYPES) => "t",
            _ => return Err("unexpected EWS namespace".into()),
        };
        let name = format!("{prefix}:{}", node.tag_name().name());
        let attrs = node
            .attributes()
            .filter(|a| a.namespace().is_none())
            .map(|a| (a.name().to_owned(), a.value().to_owned()))
            .collect();
        let mut children = Vec::new();
        let mut text = String::new();
        for child in node.children() {
            if child.is_element() {
                children.push(nodes.remove(&child.id()).ok_or("invalid EWS tree")?);
            } else if let Some(data) = payloads.remove(&child.range().start) {
                if name != "t:MimeContent" || child.text() != Some("x") {
                    return Err("invalid EWS MIME text".into());
                }
                text.push_str(data);
            } else if let Some(value) = child.text() {
                text.push_str(value);
            }
        }
        if matches!(
            name.as_str(),
            "t:ItemId" | "t:FolderId" | "t:ParentFolderId"
        ) && (!children.is_empty() || !text.trim().is_empty())
        {
            return Err(format!("invalid EWS {} content", node.tag_name().name()));
        }
        if !text.trim().is_empty()
            && (!children.is_empty()
                || matches!(name.as_str(), "m:Changes" | "t:Folders" | "t:Categories"))
        {
            return Err("invalid EWS mixed content".into());
        }
        nodes.insert(
            node.id(),
            Element {
                name,
                attrs,
                text,
                children,
            },
        );
    }
    let root = nodes
        .remove(&doc.root_element().id())
        .ok_or("missing EWS envelope")?;
    if root.name != "s:Envelope" || !payloads.is_empty() {
        return Err("invalid EWS envelope".into());
    }
    Ok(root)
}

pub(super) fn messages(input: &str, operation: &str) -> Result<Vec<Element>, String> {
    let body = envelope(input)?.into_child("s:Body")?;
    if body.children.len() != 1 {
        return Err("invalid EWS SOAP body".into());
    }
    let response = body.into_child(&format!("m:{operation}Response"))?;
    let container = response.into_child("m:ResponseMessages")?;
    let expected = format!("m:{operation}ResponseMessage");
    if container.children.is_empty() || !container.children.iter().all(|n| n.name == expected) {
        return Err("invalid EWS response messages".into());
    }
    Ok(container.children)
}

pub(super) fn single(input: &str, operation: &str) -> Result<Element, String> {
    let mut result = messages(input, operation)?;
    if result.len() != 1 {
        return Err("unexpected EWS response count".into());
    }
    result.pop().ok_or_else(|| "missing EWS response".into())
}
