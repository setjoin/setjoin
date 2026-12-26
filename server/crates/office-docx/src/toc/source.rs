use super::*;
use crate::pagination::{
    Layout, LayoutDocument, LayoutParagraph, LayoutRun, Orientation, PageNumbering, PaperSize,
    Section,
};

pub(super) struct Style {
    pub name: String,
    pub outline: Option<u8>,
}

pub(super) type Styles = BTreeMap<String, Style>;

pub(super) fn styles(bytes: Option<&[u8]>) -> Result<Styles> {
    let mut styles = Styles::new();
    let Some(bytes) = bytes else {
        return Ok(styles);
    };
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Invalid {
        byte: 0,
        reason: "styles UTF-8",
    })?;
    let doc = package::parse_xml("word/styles.xml", text).map_err(Error::Open)?;
    for node in doc
        .root_element()
        .children()
        .filter(|n| n.has_tag_name((WML_NS, "style")) && attr(*n, "type") == Some("paragraph"))
    {
        let id = attr(node, "styleId").ok_or(invalid(node, "style ID"))?;
        let name = val(node, "name").unwrap_or(id);
        let outline = child(node, "pPr").map(outline).transpose()?.flatten();
        if id.len() > 256
            || name.len() > 256
            || styles
                .insert(
                    id.to_owned(),
                    Style {
                        name: name.to_owned(),
                        outline,
                    },
                )
                .is_some()
        {
            return Err(invalid(node, "duplicate or oversized style"));
        }
    }
    Ok(styles)
}

pub(super) fn outline(ppr: Node<'_, '_>) -> Result<Option<u8>> {
    let Some(level) = child(ppr, "outlineLvl") else {
        return Ok(None);
    };
    match attr(level, "val").and_then(|v| v.parse::<u8>().ok()) {
        Some(n @ 0..=9) => Ok(Some(n + 1)), // 9 is Word's body-text sentinel
        _ => Err(invalid(level, "outline level")),
    }
}

pub(super) fn body<'a, 'i>(doc: &'a roxmltree::Document<'i>) -> Result<Node<'a, 'i>> {
    let root = doc.root_element();
    let body = child(root, "body").ok_or(invalid(root, "missing body"))?;
    if !root.has_tag_name((WML_NS, "document"))
        || root.children().filter(Node::is_element).count() != 1
    {
        return Err(invalid(root, "document structure"));
    }
    Ok(body)
}

pub(super) fn paragraphs<'a, 'i>(body: Node<'a, 'i>) -> Result<Vec<Node<'a, 'i>>> {
    let mut paragraphs = Vec::new();
    for n in body.descendants().skip(1).filter(Node::is_element) {
        if n.ancestors().nth(64).is_some() {
            return Err(Error::Limit("XML depth"));
        }
        let parent = n.parent().ok_or(invalid(n, "parent"))?;
        if n.has_tag_name((WML_NS, "sectPr"))
            && parent == body
            && n.next_sibling_element().is_some()
        {
            return Err(invalid(n, "non-final section properties"));
        }
        if n.has_tag_name((WML_NS, "p")) {
            if !matches!(parent.tag_name().name(), "body" | "sdtContent")
                || n.ancestors().skip(1).any(|a| a.has_tag_name((WML_NS, "p")))
            {
                return Err(invalid(n, "nested paragraph"));
            }
            if paragraphs.len() >= 50_000 {
                return Err(Error::Limit("paragraphs"));
            }
            paragraphs.push(n);
        }
        let allowed = match parent.tag_name().name() {
            "body" | "sdtContent" => {
                matches!(n.tag_name().name(), "p" | "sdt" | "sectPr")
            }
            "sdt" => matches!(n.tag_name().name(), "sdtPr" | "sdtEndPr" | "sdtContent"),
            "p" => matches!(
                n.tag_name().name(),
                "pPr" | "r" | "hyperlink" | "bookmarkStart" | "bookmarkEnd" | "proofErr"
            ),
            "hyperlink" => n.tag_name().name() == "r",
            "r" => matches!(
                n.tag_name().name(),
                "rPr"
                    | "t"
                    | "tab"
                    | "br"
                    | "cr"
                    | "lastRenderedPageBreak"
                    | "fldChar"
                    | "instrText"
            ),
            _ => continue,
        };
        if !allowed || n.tag_name().namespace() != Some(WML_NS) {
            return Err(invalid(n, "unsupported body content"));
        }
    }
    Ok(paragraphs)
}

fn section(node: Node<'_, '_>) -> Result<Section> {
    let mut s = Section::a4()
        .with_header_footer_distances(0, 0)
        .with_header_footer_heights(0, 0);
    if val(node, "type").is_some_and(|v| v != "nextPage") {
        return Err(invalid(node, "section break"));
    }
    if let Some(size) = child(node, "pgSz") {
        let edge = |name| {
            attr(size, name)
                .and_then(|v| v.parse().ok())
                .ok_or(invalid(size, "page size"))
        };
        s.paper_size = PaperSize::Custom {
            width_twips: edge("w")?,
            height_twips: edge("h")?,
        };
        if attr(size, "orient") == Some("landscape") {
            s.orientation = Orientation::Landscape;
        }
    }
    if let Some(m) = child(node, "pgMar") {
        for (name, target) in [
            ("top", &mut s.margins.top_twips),
            ("left", &mut s.margins.left_twips),
            ("right", &mut s.margins.right_twips),
            ("bottom", &mut s.margins.bottom_twips),
        ] {
            if let Some(v) = attr(m, name) {
                *target = v.parse().map_err(|_| invalid(m, "page margin"))?;
            }
        }
    }
    if let Some(number) = child(node, "pgNumType") {
        if attr(number, "fmt").is_some_and(|v| v != "decimal") {
            return Err(invalid(number, "page number format"));
        }
        if let Some(start) = attr(number, "start") {
            s.page_numbering =
                PageNumbering::start_at(start.parse().map_err(|_| invalid(number, "page start"))?);
        }
    }
    Ok(s)
}

pub(super) fn text(node: Node<'_, '_>) -> String {
    let mut text = String::new();
    for n in node
        .descendants()
        .filter(|n| n.tag_name().namespace() == Some(WML_NS))
    {
        match n.tag_name().name() {
            "t" => text.extend(n.children().filter(Node::is_text).filter_map(|t| t.text())),
            "tab" if n.parent().is_some_and(|p| p.has_tag_name((WML_NS, "r"))) => text.push('\t'),
            "cr" | "br" => text.push('\n'),
            _ => {}
        }
    }
    text
}

/// Paragraph-level sectPr ends its own section. A manual page break splits
/// one XML paragraph into B02 segments, so retain an explicit placement map.
pub(super) fn layout(
    engine: &Engine,
    body: Node<'_, '_>,
    paragraphs: &[Node<'_, '_>],
) -> Result<(Layout, Vec<usize>)> {
    let mut document = LayoutDocument::new(Section::a4());
    let mut placements = Vec::new();
    let mut text_bytes = 0;
    for &p in paragraphs {
        let props = child(p, "pPr");
        let mut para = LayoutParagraph::default();
        if let Some(props) = props {
            crate::pagination::apply_properties(&mut para, props);
        }
        let mut first = None;
        for run in p.descendants().filter(|n| n.has_tag_name((WML_NS, "r"))) {
            let mut style = child(run, "rPr")
                .map(crate::wordml::parse_run_style)
                .unwrap_or_default();
            // B02 only measures fonts and size. Never multiply arbitrary
            // style strings when a single run contains many manual breaks.
            style.run_style = None;
            style.color = None;
            if [
                &style.fonts.ascii,
                &style.fonts.h_ansi,
                &style.fonts.east_asia,
                &style.fonts.complex_script,
            ]
            .into_iter()
            .flatten()
            .any(|s| s.len() > 256)
            {
                return Err(Error::Limit("font name"));
            }
            let mut content = String::new();
            for n in run.children().filter(Node::is_element) {
                match n.tag_name().name() {
                    "t" => {
                        content.extend(n.children().filter(Node::is_text).filter_map(|t| t.text()))
                    }
                    "tab" => content.push('\t'),
                    "br" if attr(n, "type") == Some("page") => {
                        if document.paragraphs().len() >= 60_000 {
                            return Err(Error::Limit("layout"));
                        }
                        text_bytes += content.len();
                        if !content.is_empty() {
                            para.runs
                                .push(LayoutRun::new(std::mem::take(&mut content), style.clone()));
                        }
                        if first.is_none() && para.runs.iter().any(|r| !r.text.trim().is_empty()) {
                            first.get_or_insert(document.paragraphs().len());
                        }
                        document.append_paragraph(para);
                        para = LayoutParagraph::default();
                        if let Some(props) = props {
                            crate::pagination::apply_properties(&mut para, props);
                        }
                        para.page_break_before = true;
                    }
                    "br" | "cr" => content.push('\n'),
                    _ => {}
                }
            }
            text_bytes += content.len();
            if !content.is_empty() {
                para.runs.push(LayoutRun::new(content, style));
            }
        }
        if text_bytes > 1_000_000 || document.paragraphs().len() >= 60_000 {
            return Err(Error::Limit("layout"));
        }
        placements.push(first.unwrap_or(document.paragraphs().len()));
        document.append_paragraph(para);
        if let Some(end) = props.and_then(|pr| child(pr, "sectPr")) {
            let index = document.sections().len() - 1;
            document.sections_mut()[index] = section(end)?;
            document.push_section(Section::a4());
        }
    }
    if let Some(end) = child(body, "sectPr") {
        let index = document.sections().len() - 1;
        document.sections_mut()[index] = section(end)?;
    }
    Ok((
        document
            .layout(&engine.metrics, &engine.layout)
            .map_err(Error::Layout)?,
        placements,
    ))
}
