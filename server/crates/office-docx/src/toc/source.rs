use super::*;
use crate::pagination::{
    Layout, LayoutDocument, LayoutParagraph, LayoutRun, Orientation, PageNumberStart,
    PageNumbering, PageStartCause, PaperSize, Section,
};
use crate::style_cascade::Visibility;
use crate::wordml::{paragraph_style_id, parse_run_properties, validate_break};
use std::collections::BTreeSet;

pub(super) struct Style {
    pub name: String,
    pub outline: Option<u8>,
}

#[derive(Default)]
pub(super) struct Styles {
    pub definitions: BTreeMap<String, Style>,
    visibility: Visibility,
}

pub(super) fn styles(bytes: Option<&[u8]>) -> Result<Styles> {
    let Some(bytes) = bytes else {
        return Ok(Styles::default());
    };
    let mut styles = BTreeMap::new();
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Invalid {
        byte: 0,
        reason: "styles UTF-8",
    })?;
    let doc = package::parse_xml("word/styles.xml", text).map_err(Error::Open)?;
    let mut parents = BTreeMap::new();
    for node in doc.root_element().children().filter(|n| {
        n.has_tag_name((WML_NS, "style")) && matches!(attr(*n, "type"), None | Some("paragraph"))
    }) {
        let id = attr(node, "styleId").ok_or(invalid(node, "style ID"))?;
        let name = val(node, "name").unwrap_or(id);
        let outline = unique(node, "pPr")?.map(outline).transpose()?.flatten();
        if styles.len() >= crate::style_cascade_guard::MAX_STYLES {
            return Err(Error::Limit("paragraph styles"));
        }
        if let Some(base) = unique(node, "basedOn")? {
            let parent = attr(base, "val")
                .filter(|v| !v.trim().is_empty() && v.len() <= 256)
                .ok_or(invalid(base, "base style ID"))?;
            parents.insert(id, (parent, base));
        }
        if id.trim().is_empty()
            || id.len() > 256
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
    // Resolve forward references once, before the refresh passes. Validate the
    // entire path even when a nearer level (including body text) wins.
    let mut path = Vec::new();
    for &id in parents.keys() {
        path.clear();
        let mut current = id;
        let mut level = styles[id].outline;
        while let Some(&(parent, base)) = parents.get(current) {
            path.push(current);
            if path.contains(&parent) {
                return Err(invalid(base, "style inheritance cycle"));
            }
            // Packages may omit the definition of a base such as Normal.
            let Some(style) = styles.get(parent) else {
                break;
            };
            if path.len() >= crate::style_cascade_guard::MAX_DEPTH {
                return Err(Error::Limit("style inheritance"));
            }
            level = level.or(style.outline);
            current = parent;
        }
        if let Some(style) = styles.get_mut(id) {
            style.outline = level;
        }
    }
    let visibility =
        Visibility::parse(Some(bytes)).map_err(|reason| Error::Invalid { byte: 0, reason })?;
    Ok(Styles {
        definitions: styles,
        visibility,
    })
}

pub(super) fn outline(ppr: Node<'_, '_>) -> Result<Option<u8>> {
    let Some(level) = unique(ppr, "outlineLvl")? else {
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Break {
    Next,
    Continuous,
    Odd,
    Even,
}

struct SectionSpec {
    // Exclusive end in the layout paragraph sequence after splitting breaks.
    end: usize,
    start: Option<Break>,
    geometry: Section,
    columns: usize,
    numbering: PageNumberStart,
}

fn unique<'a, 'i>(node: Node<'a, 'i>, name: &'static str) -> Result<Option<Node<'a, 'i>>> {
    let mut matches = node.children().filter(|n| n.has_tag_name((WML_NS, name)));
    let first = matches.next();
    if let Some(duplicate) = matches.next() {
        return Err(invalid(duplicate, name));
    }
    Ok(first)
}

fn section(node: Option<Node<'_, '_>>, end: usize, index: usize) -> Result<SectionSpec> {
    let mut s = Section::a4()
        .with_header_footer_distances(0, 0)
        .with_header_footer_heights(0, 0);
    let Some(node) = node else {
        return Ok(SectionSpec {
            end,
            start: None,
            geometry: s,
            columns: 1,
            numbering: PageNumberStart::Continue,
        });
    };
    let start = match unique(node, "type")? {
        None => None,
        Some(kind) => Some(match attr(kind, "val") {
            Some("nextPage") => Break::Next,
            Some("continuous") => Break::Continuous,
            Some("oddPage") => Break::Odd,
            Some("evenPage") => Break::Even,
            _ => return Err(invalid(kind, "section break")),
        }),
    };
    if let Some(size) = unique(node, "pgSz")? {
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
    if let Some(m) = unique(node, "pgMar")? {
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
    if let Some(number) = unique(node, "pgNumType")? {
        if attr(number, "fmt").is_some_and(|v| v != "decimal") {
            return Err(invalid(number, "page number format"));
        }
        if let Some(start) = attr(number, "start") {
            s.page_numbering =
                PageNumbering::start_at(start.parse().map_err(|_| invalid(number, "page start"))?);
        }
    }
    let body = crate::pagination::engine::validate_section(&s, index)
        .map_err(Error::Layout)?
        .body_rect;
    // Measure a full-height column as one B02 page. This preserves wrapping,
    // spacing, keeps and widow control at the actual column width.
    let mut columns = 1;
    if let Some(cols) = unique(node, "cols")? {
        let bad = || invalid(cols, "section columns");
        columns = attr(cols, "num")
            .unwrap_or("1")
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=crate::sections_part_guard::MAX_COLUMNS).contains(n))
            .ok_or_else(bad)?;
        let gap = attr(cols, "space")
            .unwrap_or("0")
            .parse::<i32>()
            .ok()
            .filter(|&n| n >= 0 && n < body.width_twips)
            .ok_or_else(bad)?;
        if !matches!(attr(cols, "equalWidth"), None | Some("1" | "true" | "on"))
            || !matches!(
                attr(cols, "sep"),
                None | Some("0" | "1" | "true" | "false" | "on" | "off")
            )
            || cols.first_element_child().is_some()
        {
            return Err(bad());
        }
        let count = columns as i32;
        let width = (body.width_twips - gap.checked_mul(count - 1).ok_or_else(bad)?) / count;
        if width <= 0 {
            return Err(bad());
        }
        s.margins.right_twips += body.width_twips - width;
    }
    // Physical numbering is applied after folding columns and inserting blanks.
    let numbering = s.page_numbering.start;
    s.page_numbering = PageNumbering::continue_previous();
    Ok(SectionSpec {
        end,
        start,
        geometry: s,
        columns,
        numbering,
    })
}

// Rebuild for each refresh pass. Offsets refer to that pass's XML only.
// Keep the structural scan independent: hidden field markers still count.
pub(super) type HiddenRuns = BTreeSet<usize>;

pub(super) fn hidden_runs(paragraphs: &[Node<'_, '_>], styles: &Styles) -> Result<HiddenRuns> {
    let mut hidden = HiddenRuns::new();
    let mut bytes = 0;
    for &p in paragraphs {
        let paragraph_style = unique(p, "pPr")?
            .map(paragraph_style_id)
            .transpose()
            .map_err(|reason| invalid(p, reason))?
            .flatten();
        for run in p.descendants().filter(|n| n.has_tag_name((WML_NS, "r"))) {
            let parent = run.parent_element().ok_or(invalid(run, "run parent"))?;
            if parent != p
                && !(parent.has_tag_name((WML_NS, "hyperlink")) && parent.parent() == Some(p))
            {
                return Err(invalid(run, "nested run"));
            }
            let (style, direct) = unique(run, "rPr")?
                .map(parse_run_properties)
                .transpose()
                .map_err(|reason| invalid(run, reason))?
                .unwrap_or_default();
            if styles
                .visibility
                .hidden(paragraph_style, style.run_style.as_deref(), direct, false)
                .map_err(|reason| invalid(run, reason))?
            {
                hidden.insert(run.range().start);
            }
            // Charge source text, even when no glyph or page break is emitted.
            for item in run.children().filter(Node::is_element) {
                match item.tag_name().name() {
                    "t" => {
                        for child in item.children() {
                            if !child.is_text() {
                                return Err(invalid(item, "text child"));
                            }
                            bytes += child.text().unwrap_or_default().len();
                        }
                    }
                    "tab" | "br" | "cr" => {
                        validate_break(item, true).map_err(|reason| invalid(item, reason))?;
                        bytes += 1;
                    }
                    _ => {}
                }
                if bytes > 1_000_000 {
                    return Err(Error::Limit("layout"));
                }
            }
        }
    }
    Ok(hidden)
}

pub(super) fn text(node: Node<'_, '_>, hidden: &HiddenRuns) -> String {
    let mut text = String::new();
    for n in node
        .descendants()
        .filter(|n| n.has_tag_name((WML_NS, "r")) && !hidden.contains(&n.range().start))
        .flat_map(|run| run.children().filter(Node::is_element))
    {
        match n.tag_name().name() {
            "t" => text.extend(n.children().filter(Node::is_text).filter_map(|t| t.text())),
            "tab" => text.push('\t'),
            "cr" | "br" => text.push('\n'),
            _ => {}
        }
    }
    text
}

// A physical page can carry more than one source section. Keep a TOC view
// per (page, section) so navigation retains both identities on shared pages.
#[derive(PartialEq, Eq)]
pub(super) struct TocPage {
    pub index: usize,
    pub section_index: usize,
    pub displayed_number: u32,
}

pub(super) struct TocPlacement {
    pub first_page_index: usize,
}

pub(super) struct TocLayout {
    pub pages: Vec<TocPage>,
    pub paragraphs: Vec<TocPlacement>,
    pub diagnostics: Vec<LayoutDiagnostic>,
}

fn physical_pages(
    measured: Layout,
    sections: &[SectionSpec],
    groups: &[usize],
    column_breaks: &BTreeSet<usize>,
) -> Result<TocLayout> {
    let mut pages = Vec::new();
    let mut paragraphs = Vec::with_capacity(measured.paragraphs.len());
    let mut index = 0usize;
    let mut number = 1u32;
    let mut column = 0;
    let mut section_index = 0;
    for page in measured.pages {
        let spec = &sections[groups[page.section_index]];
        let new_section = matches!(
            page.start_cause,
            PageStartCause::DocumentStart | PageStartCause::SectionBreak
        );
        let next_column = page.start_cause == PageStartCause::Flow
            || (page.start_cause == PageStartCause::PageBreakBefore
                && page
                    .lines
                    .first()
                    .is_some_and(|l| column_breaks.contains(&l.paragraph_index)));
        if next_column && column + 1 < spec.columns {
            column += 1;
        } else {
            // Explicit page breaks bypass any unused columns. Parity refers
            // to the physical sheet sequence, independent of a number restart.
            column = 0;
            let advance = match (page.start_cause, spec.start) {
                (PageStartCause::DocumentStart, _) => 0,
                // Index zero is physical page one.
                (PageStartCause::SectionBreak, Some(Break::Odd)) if index.is_multiple_of(2) => 2,
                (PageStartCause::SectionBreak, Some(Break::Even)) if !index.is_multiple_of(2) => 2,
                _ => 1,
            };
            index += advance as usize;
            number = match spec.numbering {
                PageNumberStart::StartAt(start) if new_section => start,
                _ => number
                    .checked_add(advance)
                    .ok_or(Error::Limit("page number"))?,
            };
        }
        while let Some(placement) = measured
            .paragraphs
            .get(paragraphs.len())
            .filter(|p| p.first_page_index == page.index)
        {
            while placement.paragraph_index >= sections[section_index].end {
                section_index += 1;
            }
            let view = TocPage {
                index,
                section_index,
                displayed_number: number,
            };
            if pages.last() != Some(&view) {
                pages.push(view);
            }
            paragraphs.push(TocPlacement {
                first_page_index: pages.len() - 1,
            });
        }
    }
    Ok(TocLayout {
        pages,
        paragraphs,
        diagnostics: measured.diagnostics,
    })
}

fn paginate(
    engine: &Engine,
    body: Node<'_, '_>,
    segments: Vec<LayoutParagraph>,
    mut sections: Vec<SectionSpec>,
    column_breaks: &BTreeSet<usize>,
) -> Result<TocLayout> {
    // w:type normally describes how a section starts. Some inputs place
    // breaks on the terminating paragraphs, leaving the final type implicit.
    // Normalize that sequence once, without applying a boundary twice.
    if matches!(
        sections[0].start,
        Some(Break::Continuous | Break::Odd | Break::Even)
    ) {
        if sections.len() == 1 {
            return Err(invalid(body, "section break"));
        }
        if sections.last().is_some_and(|s| s.start.is_none()) {
            let mut previous = None;
            for spec in &mut sections {
                std::mem::swap(&mut spec.start, &mut previous);
            }
        }
    }
    let mut groups = vec![0];
    let mut document = LayoutDocument::new(sections[0].geometry.clone());
    let mut segments = segments.into_iter();
    for (i, spec) in sections.iter().enumerate() {
        if i > 0 {
            if spec.start == Some(Break::Continuous) {
                // Share the same B02 flow, including the space already used.
                let previous = &sections[i - 1];
                if spec.columns != 1
                    || previous.columns != 1
                    || spec.numbering != PageNumberStart::Continue
                    || spec.geometry.page_dimensions() != previous.geometry.page_dimensions()
                    || spec.geometry.margins != previous.geometry.margins
                {
                    return Err(invalid(body, "continuous section geometry or numbering"));
                }
            } else {
                groups.push(i);
                document.push_section(spec.geometry.clone());
            }
        }
        for paragraph in segments
            .by_ref()
            .take(spec.end - document.paragraphs().len())
        {
            document.append_paragraph(paragraph);
        }
    }
    let measured = document
        .layout(&engine.metrics, &engine.layout)
        .map_err(Error::Layout)?;
    physical_pages(measured, &sections, &groups, column_breaks)
}

/// Paragraph-level sectPr ends its own section. A manual page or column break splits
/// one XML paragraph into B02 segments, so retain an explicit placement map.
pub(super) fn layout(
    engine: &Engine,
    body: Node<'_, '_>,
    paragraphs: &[Node<'_, '_>],
    hidden: &HiddenRuns,
) -> Result<(TocLayout, Vec<usize>)> {
    let mut segments = Vec::new();
    let mut sections = Vec::new();
    let mut placements = Vec::new();
    let mut column_breaks = BTreeSet::new();
    for &p in paragraphs {
        let props = child(p, "pPr");
        let mut para = LayoutParagraph::default();
        if let Some(props) = props {
            crate::pagination::apply_properties(&mut para, props);
        }
        let mut first = None;
        for run in p.descendants().filter(|n| n.has_tag_name((WML_NS, "r"))) {
            let (mut style, _) = child(run, "rPr")
                .map(parse_run_properties)
                .transpose()
                .map_err(|reason| invalid(run, reason))?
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
            if hidden.contains(&run.range().start) {
                continue;
            }
            let mut content = String::new();
            for n in run.children().filter(Node::is_element) {
                match n.tag_name().name() {
                    "t" => {
                        content.extend(n.children().filter(Node::is_text).filter_map(|t| t.text()))
                    }
                    "tab" => content.push('\t'),
                    "br" if matches!(attr(n, "type"), Some("page" | "column")) => {
                        if segments.len() >= 60_000 {
                            return Err(Error::Limit("layout"));
                        }
                        if !content.is_empty() {
                            para.runs
                                .push(LayoutRun::new(std::mem::take(&mut content), style.clone()));
                        }
                        if first.is_none() && para.runs.iter().any(|r| !r.text.trim().is_empty()) {
                            first.get_or_insert(segments.len());
                        }
                        segments.push(para);
                        if attr(n, "type") == Some("column") {
                            column_breaks.insert(segments.len());
                        }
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
            if !content.is_empty() {
                para.runs.push(LayoutRun::new(content, style));
            }
        }
        if segments.len() >= 60_000 {
            return Err(Error::Limit("layout"));
        }
        placements.push(first.unwrap_or(segments.len()));
        segments.push(para);
        if let Some(end) = props.map(|pr| unique(pr, "sectPr")).transpose()?.flatten() {
            if sections.len() + 1 >= crate::sections_part_guard::MAX_SECTIONS {
                return Err(Error::Limit("sections"));
            }
            sections.push(section(Some(end), segments.len(), sections.len())?);
        }
    }
    sections.push(section(
        unique(body, "sectPr")?,
        segments.len(),
        sections.len(),
    )?);
    Ok((
        paginate(engine, body, segments, sections, &column_breaks)?,
        placements,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TITLE: &str =
        "<w:p><w:pPr><w:pStyle w:val='Heading1'/></w:pPr><w:r><w:t>B</w:t></w:r></w:p>";
    const COLUMNS: &str = "<w:sectPr><w:cols w:num='2' w:space='720'/></w:sectPr>";

    // Exercise field rendering, bookmark installation and the next pass's
    // cached entries without needing a ZIP fixture.
    fn refresh(content: &str, definitions: &str) -> Result<Report> {
        let sheet = format!("<w:styles xmlns:w='{WML_NS}'>{definitions}</w:styles>");
        let field = fields::render(&Instruction::parse(r#"TOC \o "1-3" \u"#)?, &[])?;
        let mut input = Input {
            xml: format!(
                "<w:document xmlns:w='{WML_NS}'><w:body>{field}{content}</w:body></w:document>"
            ),
            styles: styles(Some(sheet.as_bytes()))?,
        };
        let engine = Engine::default();
        for _ in 0..MAX_PASSES {
            let (report, next) = engine.pass(&input, true)?;
            if next == input.xml {
                assert!(report.diagnostics.is_empty());
                return Ok(report);
            }
            input.xml = next;
        }
        Err(Error::DidNotConverge)
    }

    #[test]
    fn inherited_outline_reaches_the_cache_and_body_text_stops_inheritance() -> Result<()> {
        let sheet = "<w:style w:type='paragraph' w:styleId='ChapterDerived'>
                <w:basedOn w:val='Middle'/></w:style>
            <w:style w:type='paragraph' w:styleId='Middle'>
                <w:basedOn w:val='ChapterBase'/></w:style>
            <w:style w:type='paragraph' w:styleId='ChapterBase'>
                <w:pPr><w:outlineLvl w:val='0'/></w:pPr></w:style>
            <w:style w:type='paragraph' w:styleId='Heading1'>
                <w:basedOn w:val='ChapterBase'/><w:pPr><w:outlineLvl w:val='9'/></w:pPr></w:style>";
        let title = TITLE
            .replace("Heading1", "ChapterDerived")
            .replace(">B<", ">Chapter<");
        let report = refresh(&format!("{title}{TITLE}"), sheet)?;
        assert_eq!(report.headings.len(), 1);
        assert_eq!(report.headings[0].level, 1);
        assert_eq!(report.fields[0].entries.len(), 1);
        assert_eq!(report.fields[0].entries[0].text, "Chapter");
        assert_eq!(report.fields[0].entries[0].level, Some(1));
        Ok(())
    }

    #[test]
    fn cyclic_style_bases_fail_even_with_a_direct_level() {
        let sheet = "<w:style w:type='paragraph' w:styleId='A'><w:basedOn w:val='B'/></w:style>
            <w:style w:type='paragraph' w:styleId='B'><w:basedOn w:val='A'/>
                <w:pPr><w:outlineLvl w:val='1'/></w:pPr></w:style>";
        assert!(matches!(refresh(TITLE, sheet), Err(Error::Invalid { .. })));
    }

    #[test]
    fn shared_pages_and_parity_keep_the_source_section() -> Result<()> {
        let first = TITLE.replace("</w:pPr>", "<w:sectPr/></w:pPr>");
        for (kind, index, number) in [
            ("continuous", 0, 1),
            ("nextPage", 1, 2),
            ("oddPage", 2, 3),
            ("evenPage", 1, 2),
        ] {
            let xml = format!("{first}{TITLE}<w:sectPr><w:type w:val='{kind}'/></w:sectPr>");
            let report = refresh(&xml, "")?;
            let h = &report.headings[1];
            assert_eq!((h.section, h.page_index, h.page_number), (1, index, number));
            assert_eq!(report.fields[0].entries[1].page_number, Some(number));
        }
        let first = first.replace(
            "<w:sectPr/>",
            "<w:sectPr><w:type w:val='evenPage'/></w:sectPr>",
        );
        let xml = format!(
            "<w:p><w:r><w:br w:type='page'/></w:r></w:p>{first}{TITLE}
            <w:sectPr><w:pgNumType w:start='17'/></w:sectPr>"
        );
        let report = refresh(&xml, "")?;
        assert_eq!(report.headings[1].page_index, 3);
        assert_eq!(report.fields[0].entries[1].page_number, Some(17));
        Ok(())
    }

    #[test]
    fn continuous_sections_share_remaining_height_and_preserve_later_breaks() -> Result<()> {
        let tall = TITLE.replace(
            "</w:pPr>",
            "<w:spacing w:line='8000' w:lineRule='exact'/></w:pPr>",
        );
        let first = tall.replace("</w:pPr>", "<w:sectPr/></w:pPr>");
        let middle = tall.replace(
            "</w:pPr>",
            "<w:sectPr><w:type w:val='continuous'/></w:sectPr></w:pPr>",
        );
        let xml = format!("{first}{middle}{TITLE}<w:sectPr><w:type w:val='evenPage'/></w:sectPr>");
        let report = refresh(&xml, "")?;
        let headings: Vec<_> = report
            .headings
            .iter()
            .map(|h| (h.section, h.page_number))
            .collect();
        assert_eq!(headings, [(0, 1), (1, 2), (2, 4)]);
        Ok(())
    }

    #[test]
    fn columns_wrap_at_column_width_and_count_physical_pages() -> Result<()> {
        // Three exact-height paragraphs fit per column on A4.
        let line = "<w:p><w:pPr><w:spacing w:line='4000' w:lineRule='exact'/></w:pPr>
            <w:r><w:t>x</w:t></w:r></w:p>";
        let short = line.repeat(4);
        let wide = line
            .replace(">x<", &format!(">{}<", "文".repeat(30)))
            .repeat(4);
        for (prefix, page) in [
            (short, 1),
            (line.repeat(7), 2),
            (wide, 2),
            ("<w:p><w:r><w:br w:type='page'/></w:r></w:p>".into(), 2),
            ("<w:p><w:r><w:br w:type='column'/></w:r></w:p>".into(), 1),
        ] {
            let report = refresh(&format!("{prefix}{TITLE}{COLUMNS}"), "")?;
            assert_eq!(report.fields[0].entries[0].page_number, Some(page));
            assert_eq!(report.headings[0].page_index, page as usize - 1);
        }
        Ok(())
    }

    #[test]
    fn invalid_or_unsupported_sections_fail_closed() {
        for properties in [
            "<w:cols w:num='0'/>",
            "<w:cols w:num='46'/>",
            "<w:cols w:num='3' w:space='2147483647'/>",
            "<w:cols w:num='2' w:space='9026'/>",
            "<w:cols w:equalWidth='0'><w:col w:w='700'/></w:cols>",
            "<w:cols/><w:cols/>",
            "<w:type w:val='continuous'/>",
            "<w:type w:val='nextColumn'/>",
        ] {
            assert!(refresh(&format!("<w:sectPr>{properties}</w:sectPr>"), "").is_err());
        }
    }
}
