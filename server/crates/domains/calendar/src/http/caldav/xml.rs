//! Go encoding/xml wire order, whitespace, escaping and empty-element form.
//! CalDAV's response catalog deliberately retains Go's omitted empty markers.
pub use setjoin_http_wire::xml_escape as escape;

pub const CAL: &str = "urn:ietf:params:xml:ns:caldav";
pub const HEADER: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
#[derive(Clone)]
pub struct Element {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub text: String,
    pub children: Vec<Element>,
    pub raw: Option<String>,
}
pub fn text(name: &str, value: impl Into<String>) -> Element {
    Element {
        name: name.into(),
        attrs: vec![],
        text: value.into(),
        children: vec![],
        raw: None,
    }
}
pub fn node(name: &str, children: Vec<Element>) -> Element {
    let mut e = text(name, "");
    e.children = children;
    e
}
impl Element {
    pub fn attr(mut self, name: &str, value: &str) -> Self {
        self.attrs.push((name.into(), value.into()));
        self
    }
    pub fn cal(self) -> Self {
        self.attr("xmlns", CAL)
    }
    fn write(&self, depth: usize, out: &mut String) {
        let indent = "  ".repeat(depth);
        out.push_str(&indent);
        out.push('<');
        out.push_str(&self.name);
        for (k, v) in &self.attrs {
            out.push(' ');
            out.push_str(k);
            out.push_str("=\"");
            out.push_str(&escape(v));
            out.push('"');
        }
        out.push('>');
        out.push_str(&escape(&self.text));
        if let Some(raw) = &self.raw {
            out.push_str(raw);
        }
        if !self.children.is_empty() {
            out.push('\n');
            for c in &self.children {
                c.write(depth + 1, out);
                out.push('\n');
            }
            out.push_str(&indent);
        }
        out.push_str("</");
        out.push_str(&self.name);
        out.push('>');
    }
    pub fn document(&self) -> String {
        let mut s = HEADER.to_owned();
        self.write(0, &mut s);
        s
    }
}
pub fn response(href: &str, present: Vec<Element>, missing: Vec<Element>, all: bool) -> Element {
    let mut children = vec![text("href", href)];
    for (props, status, include) in [
        (present, "HTTP/1.1 200 OK", all),
        (missing, "HTTP/1.1 404 Not Found", false),
    ] {
        if include || !props.is_empty() {
            children.push(node(
                "propstat",
                vec![node("prop", props), text("status", status)],
            ));
        }
    }
    node("response", children)
}
pub fn multistatus(responses: Vec<Element>, token: Option<&str>) -> String {
    let mut children = responses;
    if let Some(t) = token {
        children.push(text("sync-token", t));
    }
    node("multistatus", children)
        .attr("xmlns", "DAV:")
        .attr("xmlns:C", CAL)
        .document()
}
pub fn components() -> Element {
    node(
        "supported-calendar-component-set",
        ["VEVENT", "VTODO"]
            .iter()
            .map(|t| text("comp", "").cal().attr("name", t))
            .collect(),
    )
    .cal()
}

// Namespace-aware request tree: strict XML, no DTD/entity expansion, and the
// first document only (encoding/xml.Decoder.Decode ignores trailing documents).
#[derive(Default)]
pub struct Input {
    pub name: String,
    pub ns: String,
    pub text: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Input>,
}
impl Input {
    pub(in crate::http) fn dav_hrefs(&self) -> impl Iterator<Item = &str> {
        self.children
            .iter()
            .filter(|c| c.ns == "DAV:" && c.name == "href" && c.children.is_empty())
            .map(|c| c.text.as_str())
    }
    pub fn child(&self, name: &str) -> Option<&Input> {
        self.children.iter().find(|c| c.name == name)
    }
    pub fn attr(&self, name: &str) -> &str {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    }
}
pub(crate) fn parse(bytes: &[u8]) -> Result<Input, ()> {
    use quick_xml::{events::Event, name::ResolveResult, NsReader};
    let source = std::str::from_utf8(bytes).map_err(|_| ())?;
    let mut reader = NsReader::from_str(source);
    reader.config_mut().expand_empty_elements = true;
    let mut stack: Vec<Input> = vec![];
    loop {
        match reader.read_event().map_err(|_| ())? {
            Event::Start(e) => {
                // Bound recursive traversal and drop, as in the CardDAV REPORT preflight.
                if stack.len() >= 32 {
                    return Err(());
                }
                let (ns, name) = reader.resolver().resolve_element(e.name());
                let ns = match ns {
                    ResolveResult::Bound(n) => String::from_utf8_lossy(n.as_ref()).into_owned(),
                    ResolveResult::Unknown(n) => String::from_utf8_lossy(&n).into_owned(),
                    ResolveResult::Unbound => String::new(),
                };
                let attrs = e
                    .attributes()
                    .map(|a| {
                        let a = a.map_err(|_| ())?;
                        Ok((
                            String::from_utf8_lossy(a.key.as_ref()).into_owned(),
                            a.decoded_and_normalized_value(
                                quick_xml::XmlVersion::Implicit1_0,
                                reader.decoder(),
                            )
                            .map_err(|_| ())?
                            .into_owned(),
                        ))
                    })
                    .collect::<Result<_, ()>>()?;
                stack.push(Input {
                    name: String::from_utf8_lossy(name.as_ref()).into_owned(),
                    ns,
                    attrs,
                    ..Input::default()
                });
            }
            Event::End(_) => {
                let node = stack.pop().ok_or(())?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node)
                } else {
                    return Ok(node);
                }
            }
            Event::Text(e) => {
                let s = e.xml10_content().map_err(|_| ())?;
                if let Some(parent) = stack.last_mut() {
                    parent.text.push_str(&s)
                } else if !s.trim().is_empty() {
                    return Err(());
                }
            }
            Event::GeneralRef(e) => {
                let s = e.decode().map_err(|_| ())?;
                let value = if let Some(c) = e.resolve_char_ref().map_err(|_| ())? {
                    c.to_string()
                } else {
                    quick_xml::escape::resolve_predefined_entity(&s)
                        .ok_or(())?
                        .into()
                };
                if let Some(p) = stack.last_mut() {
                    p.text.push_str(&value)
                } else {
                    return Err(());
                }
            }
            Event::CData(e) => {
                if let Some(p) = stack.last_mut() {
                    p.text.push_str(&e.xml10_content().map_err(|_| ())?)
                } else {
                    return Err(());
                }
            }
            Event::Eof => return Err(()),
            Event::DocType(_) => {} // Go ignores the declaration, never fetches it.
            _ => {}
        }
    }
}
pub const PROPERTIES: &[&str] = &[
    "resourcetype",
    "displayname",
    "getetag",
    "getcontenttype",
    "getcontentlength",
    "calendar-data",
    "calendar-home-set",
    "calendar-user-address-set",
    "principal-URL",
    "current-user-principal",
    "supported-report-set",
    "supported-calendar-component-set",
    "calendar-timezone",
    "schedule-inbox-URL",
    "schedule-outbox-URL",
];
pub const ALL: &[&str] = &[
    "resourcetype",
    "displayname",
    "getetag",
    "getcontenttype",
    "getcontentlength",
    "supported-calendar-component-set",
];
pub fn is_cal(name: &str) -> bool {
    matches!(
        name,
        "calendar-data"
            | "calendar-home-set"
            | "calendar-user-address-set"
            | "supported-calendar-component-set"
            | "calendar-timezone"
            | "schedule-inbox-URL"
            | "schedule-outbox-URL"
    )
}
pub fn requested(root: Option<&Input>) -> Option<Vec<&'static str>> {
    let props = root?.child("prop")?;
    Some(
        PROPERTIES
            .iter()
            .copied()
            .filter(|name| {
                props
                    .children
                    .iter()
                    .any(|p| p.name == *name && (!is_cal(name) || p.ns == CAL))
            })
            .collect(),
    )
}
pub fn property(name: &str, value: impl Into<String>) -> Element {
    let e = text(name, value);
    if is_cal(name) {
        e.cal()
    } else {
        e
    }
}
pub fn properties(
    href: &str,
    req: Option<&[&str]>,
    lookup: impl Fn(&str) -> Option<Option<Element>>,
) -> Element {
    let mut present = vec![];
    let mut missing = vec![];
    let mut omitted_present = false;
    for &name in req.unwrap_or(ALL) {
        match lookup(name) {
            Some(Some(value)) => present.push(value),
            Some(None) => omitted_present = true,
            None if req.is_some() => missing.push(property(name, "")),
            None => {}
        }
    }
    response(href, present, missing, req.is_none() || omitted_present)
}
pub fn reports() -> Element {
    let names = [
        "calendar-query",
        "calendar-multiget",
        "free-busy-query",
        "sync-collection",
    ];
    node(
        "supported-report-set",
        names
            .iter()
            .map(|name| {
                let inner = if *name == "sync-collection" {
                    "<sync-collection xmlns=\"DAV:\"/>".into()
                } else {
                    format!("<{name} xmlns=\"{CAL}\"/>")
                };
                let mut report = text("report", "");
                report.raw = Some(inner);
                node("supported-report", vec![report])
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::{escape, parse};

    #[test]
    fn dav_text_round_trips_metacharacters_and_normalizes_forbidden_controls() {
        let escaped = escape("海 & < > \" '\t\n\r\u{1}");
        assert_eq!(
            escaped,
            "海 &amp; &lt; &gt; &#34; &#39;&#x9;&#xA;&#xD;\u{fffd}"
        );
        let body = format!("<name>{escaped}<![CDATA[ <extra> ]]>&#x2605;</name>");
        let parsed = parse(body.as_bytes()).unwrap();
        assert_eq!(parsed.text, "海 & < > \" '\t\n\r\u{fffd} <extra> ★");
        assert_eq!(parsed.ns, "");
    }

    #[test]
    fn multiget_selects_only_direct_text_only_dav_hrefs() {
        let root = parse(
            br#"<c:calendar-multiget xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">
                <d:href>/42/one.ics</d:href>
                <c:href>/42/foreign.ics</c:href>
                <href>/42/unqualified.ics</href>
                <d:href>/42/t<c:other/>wo.ics</d:href>
                <d:prop><d:href>/42/nested.ics</d:href></d:prop>
                <href xmlns="DAV:">/42/a&amp;b.ics</href>
            </c:calendar-multiget>"#,
        )
        .unwrap();
        assert_eq!(
            root.dav_hrefs().collect::<Vec<_>>(),
            ["/42/one.ics", "/42/a&b.ics"]
        );
    }

    #[test]
    fn dav_tree_limits_nesting_including_empty_elements() {
        let nested = |depth| format!("{}<leaf/>{}", "<x>".repeat(depth), "</x>".repeat(depth));
        assert!(parse(nested(31).as_bytes()).is_ok());
        assert!(parse(nested(32).as_bytes()).is_err());
    }

    #[test]
    fn dav_parser_requires_a_complete_root_before_property_reads() {
        for s in [
            "text<name/>",
            "&amp;<name/>",
            "<![CDATA[outside]]><name/>",
            "<name>missing end",
            "<name>&unknown;</name>",
        ] {
            assert!(parse(s.as_bytes()).is_err(), "{s:?}");
        }
    }
}
