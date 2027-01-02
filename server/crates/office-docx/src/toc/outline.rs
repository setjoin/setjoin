use super::*;
use std::collections::BTreeSet;

struct Bookmarks {
    reserved: BTreeSet<String>,
    duplicates: BTreeSet<String>,
    used: BTreeSet<u32>,
    ends: BTreeMap<u32, usize>,
    next: u32,
}

fn id(n: Node<'_, '_>) -> Option<u32> {
    attr(n, "id")?.parse().ok()
}

fn bookmark_key(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

impl Bookmarks {
    fn collect(body: Node<'_, '_>, fields: &[Field]) -> Result<Self> {
        let mut result = Self {
            reserved: BTreeSet::new(),
            duplicates: BTreeSet::new(),
            used: BTreeSet::new(),
            ends: BTreeMap::new(),
            next: 1,
        };
        let mut unusable = BTreeSet::new();
        let mut links = Vec::new();
        let mut instruction = String::new();
        for n in body
            .descendants()
            .filter(|n| n.tag_name().namespace() == Some(WML_NS))
        {
            match n.tag_name().name() {
                "bookmarkStart" => {
                    if let Some(name) = attr(n, "name") {
                        if !result.reserved.insert(bookmark_key(name)) {
                            result.duplicates.insert(bookmark_key(name));
                        }
                    }
                    if let Some(key) = id(n) {
                        if !result.used.insert(key) {
                            unusable.insert(key);
                        }
                    }
                }
                "bookmarkEnd" => {
                    if let Some(key) = id(n) {
                        // Reserve every ID, but only a paragraph child can
                        // pair with the direct start checked by existing().
                        if result.ends.insert(key, n.range().start).is_some()
                            || !n.parent().is_some_and(|p| p.has_tag_name((WML_NS, "p")))
                        {
                            unusable.insert(key);
                        }
                    }
                }
                "hyperlink" => links.extend(attr(n, "anchor").map(bookmark_key)),
                // fields::scan validates the markers but omits preserved fields.
                // Join runs until the separator, or the end for an uncached REF.
                "instrText" => {
                    for part in n.children().filter(Node::is_text).filter_map(|t| t.text()) {
                        if instruction.len() + part.len() > MAX_INSTRUCTION_BYTES {
                            return Err(Error::Limit("instruction"));
                        }
                        instruction.push_str(part);
                    }
                }
                "fldChar" => {
                    let mut words = instruction.split_whitespace();
                    if words.next().is_some_and(|s| s.eq_ignore_ascii_case("REF")) {
                        if let Some(target) = words.next() {
                            links.push(bookmark_key(target.trim_matches('"')));
                        }
                    }
                    instruction.clear();
                }
                _ => {}
            }
        }
        result.used.extend(result.ends.keys());
        for key in unusable {
            result.ends.remove(&key);
        }
        // Never recycle a deleted target still referenced by another field.
        result.reserved.extend(links);
        result.reserved.extend(
            fields
                .iter()
                .flat_map(|f| &f.entries)
                .filter_map(|e| e.page_ref.as_deref().map(bookmark_key)),
        );
        Ok(result)
    }

    fn existing(&self, p: Node<'_, '_>, segment: Range<usize>) -> Option<String> {
        for n in p
            .children()
            .filter(|n| n.has_tag_name((WML_NS, "bookmarkStart")))
        {
            if let (Some(name), Some(end)) =
                (attr(n, "name"), id(n).and_then(|k| self.ends.get(&k)))
            {
                if name
                    .get(..4)
                    .is_some_and(|s| s.eq_ignore_ascii_case("_Toc"))
                    && segment.contains(&n.range().start)
                    && name.len() <= 40
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && !self.duplicates.contains(&bookmark_key(name))
                    && *end > n.range().start
                    && *end < p.range().end
                {
                    return Some(name.to_owned());
                }
            }
        }
        None
    }

    fn allocate(&mut self) -> (u32, String) {
        // The XML node limit bounds both sets well below u32::MAX.
        loop {
            let key = self.next;
            self.next += 1;
            let name = format!("_Toc{key}");
            if !self.used.contains(&key) && !self.reserved.contains(&bookmark_key(&name)) {
                return (key, name);
            }
        }
    }
}

struct Candidate<'a> {
    id: &'a str,
    name: &'a str,
    style_level: Option<u8>,
    outline: Option<u8>,
    custom: Option<u8>,
}

fn builtin(name: &str) -> Option<u8> {
    let name = name.to_ascii_lowercase();
    name.strip_prefix("heading")?
        .trim()
        .parse()
        .ok()
        .filter(|n| (1..=9).contains(n))
}

impl<'a> Candidate<'a> {
    fn read(p: Node<'a, '_>, input: &'a Input, engine: &Engine) -> Result<Self> {
        let props = child(p, "pPr");
        let id = props.and_then(|n| val(n, "pStyle")).unwrap_or_default();
        if id.len() > 256 {
            return Err(invalid(p, "style ID"));
        }
        let style = input.styles.definitions.get(id);
        let name = style.map_or(id, |s| s.name.as_str());
        let style_level = style
            .and_then(|s| s.outline)
            .or_else(|| builtin(id))
            .or_else(|| builtin(name));
        let outline = props.map(source::outline).transpose()?.flatten();
        let custom = engine
            .custom_styles
            .get(id)
            .or_else(|| engine.custom_styles.get(name))
            .copied();
        Ok(Self {
            id,
            name,
            style_level,
            outline,
            custom,
        })
    }

    fn mapped(&self, code: &Instruction) -> Option<u8> {
        code.styles
            .get(self.id)
            .or_else(|| code.styles.get(self.name))
            .copied()
    }

    fn selected(&self, code: &Instruction) -> Option<u8> {
        if let Some(level) = self.mapped(code) {
            return Some(level);
        }
        if code.range.is_none() && !code.use_outline && !code.styles.is_empty() {
            return None;
        }
        let level = self
            .custom
            .or(if code.use_outline { self.outline } else { None })
            .or(self.style_level)?;
        let (min, max) = code.range.unwrap_or((1, 9));
        (min..=max).contains(&level).then_some(level)
    }
}

// Index each control once, even when thousands of headings share its properties.
fn content_locks(body: Node<'_, '_>) -> Result<BTreeMap<usize, usize>> {
    let mut locks = BTreeMap::new();
    for control in body
        .descendants()
        .filter(|n| n.has_tag_name((WML_NS, "sdt")))
    {
        let mut markers = control
            .children()
            .filter(|n| n.has_tag_name((WML_NS, "sdtPr")))
            .flat_map(|props| props.children())
            .filter(|n| n.has_tag_name((WML_NS, "lock")));
        let Some(lock) = markers.next() else { continue };
        if let Some(duplicate) = markers.next() {
            return Err(invalid(duplicate, "duplicate content control lock"));
        }
        match attr(lock, "val") {
            Some("unlocked" | "sdtLocked") => {}
            Some("contentLocked" | "sdtContentLocked") => {
                locks.insert(control.range().start, lock.range().start);
            }
            _ => return Err(invalid(lock, "content control lock")),
        }
    }
    Ok(locks)
}

fn diagnose(
    index: usize,
    field: &Field,
    control_lock: Option<usize>,
    paragraphs: &[Node<'_, '_>],
    targets: &BTreeMap<&str, (u8, &Heading)>,
    diagnostics: &mut Vec<Diagnostic>,
    hidden: &source::HiddenRuns,
) {
    let marker = field.paragraphs.clone().find_map(|i| {
        paragraphs[i]
            .descendants()
            .find(|&n| fields::locked_marker(n))
            .map(|n| (i, n.range().start))
    });
    let control = control_lock.map(|byte| (field.paragraphs.start, byte));
    if let Some((paragraph, byte)) = marker.or(control) {
        diagnostics.push(Diagnostic {
            field: index,
            paragraph,
            byte,
            target: None,
            problem: Problem::Locked,
        });
    }
    for item in &field.entries {
        let p = paragraphs[item.paragraph];
        let links = || p.children().filter(|n| fields::visible_link(*n, hidden));
        let conflicting_link = links().find(|&n| attr(n, "anchor") != item.hyperlink.as_deref());
        let target = item.hyperlink.as_ref().or(item.page_ref.as_ref());
        let problem = if conflicting_link.is_some()
            || (item.hyperlink.is_some()
                && item.page_ref.is_some()
                && item.hyperlink != item.page_ref)
        {
            Problem::ConflictingTargets
        } else if target.is_none_or(|s| s.is_empty())
            || (field.instruction.hyperlinks && item.hyperlink.is_none())
        {
            Problem::MissingTarget
        } else if let Some((level, h)) = target.and_then(|s| targets.get(s.as_str())) {
            if item.text == h.text
                && item.page_number == Some(h.page_number)
                && item.level == Some(*level)
            {
                continue;
            }
            Problem::StaleEntry
        } else {
            Problem::BrokenTarget
        };
        diagnostics.push(Diagnostic {
            field: index,
            paragraph: item.paragraph,
            byte: conflicting_link
                .or_else(|| links().next())
                .or_else(|| {
                    // A split PAGEREF can end with a run containing only
                    // switches. Locate its first run, past the outer TOC code.
                    p.descendants()
                        .rev()
                        .take_while(|n| {
                            !n.has_tag_name((WML_NS, "fldChar"))
                                || attr(*n, "fldCharType") != Some("begin")
                        })
                        .filter(|n| n.has_tag_name((WML_NS, "instrText")))
                        .last()
                })
                .unwrap_or(p)
                .range()
                .start,
            target: target.cloned(),
            problem,
        });
    }
}

// Match source::layout's first non-empty visible segment. Keep its leading
// break for bookmark insertion and stop reusing targets at the next break.
fn title_segment<'a, 'i>(
    p: Node<'a, 'i>,
    hidden: &source::HiddenRuns,
) -> (Option<Node<'a, 'i>>, usize) {
    let mut last = None;
    let mut seen_text = false;
    for run in p
        .descendants()
        .filter(|n| n.has_tag_name((WML_NS, "r")) && !hidden.contains(&n.range().start))
    {
        for n in run.children().filter(Node::is_element) {
            if n.has_tag_name((WML_NS, "t"))
                && n.children()
                    .filter(Node::is_text)
                    .any(|t| t.text().is_some_and(|s| !s.trim().is_empty()))
            {
                seen_text = true;
            }
            if n.has_tag_name((WML_NS, "br")) && matches!(attr(n, "type"), Some("page" | "column"))
            {
                if seen_text {
                    return (last, n.range().start);
                }
                last = Some(n);
            }
        }
    }
    (last, p.range().end)
}

// A default namespace alone cannot qualify WordprocessingML attributes.
// Choose a body binding once, avoiding shadows in later heading scopes.
fn unused_prefix(scope: Node<'_, '_>) -> String {
    let mut used = BTreeSet::new();
    for node in scope.document().descendants().filter(Node::is_element) {
        for name in node.namespaces().filter_map(|ns| ns.name()) {
            if name.starts_with("wToc") {
                used.insert(name);
            }
        }
    }
    let mut prefix = String::from("wToc");
    let mut suffix = 0;
    while used.contains(prefix.as_str()) {
        suffix += 1;
        prefix = format!("wToc{suffix}");
    }
    prefix
}

fn wml_prefix<'a>(scope: Node<'a, '_>, fallback: &'a mut Option<String>) -> &'a str {
    if scope.lookup_namespace_uri(Some("w")) == Some(WML_NS) {
        return "w";
    }
    if let Some(prefix) = scope
        .namespaces()
        .filter(|ns| ns.uri() == WML_NS)
        .find_map(|ns| ns.name())
    {
        return prefix;
    }
    fallback
        .get_or_insert_with(|| unused_prefix(scope))
        .as_str()
}

// A bookmark must sit outside hyperlinks and preserved fields. fields::scan
// has checked the markers and excluded nested fields in heading paragraphs.
// If the next marker is a separator or end, the cut is still inside a field.
// Include hidden markers even though their runs do not contribute title text.
fn bookmark_boundary<'a, 'i>(p: Node<'a, 'i>, br: Node<'a, 'i>) -> Node<'a, 'i> {
    let outside_link = |node: Node<'a, 'i>| {
        node.ancestors()
            .find(|n| n.has_tag_name((WML_NS, "hyperlink")))
            .unwrap_or(node)
    };
    let mut cut = outside_link(br);
    for marker in p
        .descendants()
        .filter(|n| n.has_tag_name((WML_NS, "fldChar")))
    {
        if marker.range().start < cut.range().end {
            continue;
        }
        if attr(marker, "fldCharType") == Some("begin") {
            break;
        }
        cut = outside_link(marker);
    }
    cut
}

fn bookmark_xml(
    xml: &str,
    p: Node<'_, '_>,
    boundary: Option<Node<'_, '_>>,
    segment_end: usize,
    id: u32,
    name: &str,
    prefix: &str,
) -> Result<String> {
    let raw = &xml[p.range()];
    let mut start = p
        .children()
        .find(|n| n.is_element() && !n.has_tag_name((WML_NS, "pPr")))
        .ok_or(invalid(p, "empty heading"))?
        .range()
        .start
        - p.range().start;
    let end = raw.rfind("</").ok_or(invalid(p, "heading end"))?;
    let mut close_run = String::new();
    let mut open_run = String::new();
    if let Some(br) = boundary {
        let mut cut = bookmark_boundary(p, br);
        if cut.parent() != Some(p) {
            let run = cut
                .parent()
                .filter(|r| r.parent() == Some(p) && r.has_tag_name((WML_NS, "r")))
                .ok_or(invalid(cut, "nested heading break"))?;
            if cut.next_sibling_element().is_some() {
                // Split the run at the cut and retain its exact formatting.
                let (opening, qname) =
                    crate::model::opening_tag(&xml[run.range()]).ok_or(invalid(run, "run"))?;
                close_run = format!("</{qname}>");
                open_run = opening;
                if let Some(props) = child(run, "rPr") {
                    open_run.push_str(&xml[props.range()]);
                }
            } else {
                cut = run;
            }
        }
        if cut.range().end > segment_end {
            return Err(invalid(br, "no bookmark position in title segment"));
        }
        start = cut.range().end - p.range().start;
    }
    Ok(format!(
        "{}{close_run}<{prefix}:bookmarkStart {prefix}:id=\"{id}\" {prefix}:name=\"{name}\"/>\
         {open_run}{}<{prefix}:bookmarkEnd {prefix}:id=\"{id}\"/>{}",
        &raw[..start],
        &raw[start..end],
        &raw[end..]
    ))
}

// fields::render emits standalone paragraphs. Only their common parent survives
// replacement, so a binding on the old first paragraph cannot be inherited.
fn field_xml(parent: Node<'_, '_>, rendered: String, prefix: &str) -> Result<String> {
    let opening = format!("<w:p xmlns:w=\"{WML_NS}\">");
    let xml = rendered.replace(&opening, "<w:p>");
    if prefix == "w" {
        return Ok(xml);
    }

    // Only generated tags contain qualified names. Escaped titles and field
    // instructions can themselves contain literal "w:" and must stay intact.
    let mut out = String::with_capacity(xml.len());
    let qualified = format!("{prefix}:");
    for fragment in xml.split('<').skip(1) {
        let (tag, text) = fragment.split_once('>').ok_or(invalid(parent, "TOC tag"))?;
        out.push('<');
        out.push_str(&tag.replace("w:", &qualified));
        out.push('>');
        out.push_str(text);
        if out.len() > MAX_XML_BYTES {
            return Err(Error::Limit("rendered XML"));
        }
    }
    Ok(out)
}

#[derive(Default)]
struct Changes {
    spans: Vec<(Range<usize>, String)>,
    bytes: usize,
}

impl Changes {
    fn replace(&mut self, range: Range<usize>, value: String) -> Result<()> {
        self.bytes += value.len();
        if self.bytes > MAX_XML_BYTES {
            return Err(Error::Limit("rendered XML"));
        }
        self.spans.push((range, value));
        Ok(())
    }

    fn apply(mut self, xml: &str) -> Result<String> {
        self.spans.sort_by_key(|(r, _)| r.start);
        let mut out = String::new();
        let mut pos = 0;
        for (range, value) in self.spans {
            out.push_str(&xml[pos..range.start]);
            out.push_str(&value);
            pos = range.end;
        }
        out.push_str(&xml[pos..]);
        if out.len() > MAX_XML_BYTES {
            return Err(Error::Limit("rendered XML"));
        }
        Ok(out)
    }
}

pub(super) fn build(
    engine: &Engine,
    input: &Input,
    paragraphs: &[Node<'_, '_>],
    mut fields: Vec<Field>,
    body: Node<'_, '_>,
    write: bool,
    hidden: &source::HiddenRuns,
) -> Result<(Report, String)> {
    let locks = content_locks(body)?;
    let content_lock = |i: usize| {
        paragraphs[i]
            .ancestors()
            .filter(|n| n.has_tag_name((WML_NS, "sdt")))
            .find_map(|n| locks.get(&n.range().start).copied())
    };
    let mut books = Bookmarks::collect(body, &fields)?;
    let mut changes = Changes::default();
    let mut fallback = None;
    let mut headings = Vec::new();
    let mut candidates = Vec::new();
    let mut diagnostics = Vec::new();
    let (layout, placements) = source::layout(engine, body, paragraphs, hidden)?;
    for (paragraph, &p) in paragraphs.iter().enumerate() {
        if fields.iter().any(|f| f.paragraphs.contains(&paragraph)) {
            continue;
        }
        let candidate = Candidate::read(p, input, engine)?;
        let level = candidate
            .custom
            .or(candidate.outline)
            .or(candidate.style_level)
            .filter(|&n| n <= 9)
            .or_else(|| fields.iter().find_map(|f| candidate.mapped(&f.instruction)));
        let Some(level) = level else { continue };
        let text = source::text(p, hidden)
            .trim()
            .replace(['\n', '\t', '\r'], " ");
        if text.is_empty() {
            continue;
        }
        if headings.len() >= MAX_HEADINGS {
            return Err(Error::Limit("headings"));
        }
        let page = &layout.pages[layout.paragraphs[placements[paragraph]].first_page_index];
        let (boundary, end) = title_segment(p, hidden);
        let start = boundary.map_or(p.range().start, |br| br.range().end);
        let mut bookmark = books.existing(p, start..end);
        if write && bookmark.is_none() && content_lock(paragraph).is_none() {
            let (id, name) = books.allocate();
            let prefix = wml_prefix(p, &mut fallback);
            changes.replace(
                p.range(),
                bookmark_xml(&input.xml, p, boundary, end, id, &name, prefix)?,
            )?;
            bookmark = Some(name);
        }
        headings.push(Heading {
            text,
            level,
            paragraph,
            section: page.section_index,
            page_index: page.index,
            page_number: page.displayed_number,
            bookmark,
        });
        candidates.push(candidate);
    }
    let mut count = 0;
    for (index, field) in fields.iter_mut().enumerate() {
        // fields::scan requires every paragraph in a TOC to share one parent.
        let lock = content_lock(field.paragraphs.start);
        field.locked |= lock.is_some();
        let mut targets = BTreeMap::new();
        let mut entries = Vec::new();
        for (heading, candidate) in headings.iter().zip(&candidates) {
            if let Some(level) = candidate.selected(&field.instruction) {
                if let Some(name) = heading.bookmark.as_deref() {
                    targets.insert(name, (level, heading));
                } else if write && !field.locked {
                    return Err(invalid(
                        paragraphs[heading.paragraph],
                        "locked heading needs a bookmark",
                    ));
                }
                entries.push((level, heading));
            }
        }
        diagnose(
            index,
            field,
            lock,
            paragraphs,
            &targets,
            &mut diagnostics,
            hidden,
        );
        if write && !field.locked {
            count += entries.len();
            if count > MAX_ENTRIES {
                return Err(Error::Limit("entries"));
            }
            let first = paragraphs[field.paragraphs.start];
            let parent = first.parent_element().ok_or(invalid(first, "TOC parent"))?;
            let end = paragraphs[field.paragraphs.end - 1].range().end;
            let rendered = fields::render(&field.instruction, &entries)?;
            let prefix = wml_prefix(parent, &mut fallback);
            let replacement = field_xml(parent, rendered, prefix)?;
            changes.replace(first.range().start..end, replacement)?;
        }
    }
    if let Some(prefix) = fallback {
        let header =
            crate::model::tag_header(&input.xml[body.range()]).ok_or(invalid(body, "body"))?;
        let at = body.range().start + header.len();
        changes.replace(at..at, format!(" xmlns:{prefix}=\"{WML_NS}\""))?;
    }
    let report = Report {
        headings,
        fields,
        diagnostics,
        layout_diagnostics: layout.diagnostics,
    };
    Ok((report, changes.apply(&input.xml)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOC: &str = "<w:p><w:r><w:fldChar w:fldCharType='begin' w:dirty='1'/></w:r>
        <w:r><w:instrText>TOC</w:instrText></w:r>
        <w:r><w:fldChar w:fldCharType='separate'/></w:r></w:p>
        <w:p><w:r><w:t>Cached</w:t></w:r><w:r><w:fldChar w:fldCharType='end'/></w:r></w:p>";
    const HEADING: &str =
        "<w:p><w:pPr><w:pStyle w:val='Heading1'/></w:pPr><w:r><w:t>Title</w:t></w:r></w:p>";

    fn control(lock: &str, content: &str) -> String {
        format!(
            "<w:sdt><w:sdtPr><w:lock w:val='{lock}'/></w:sdtPr>
             <w:sdtContent>{content}</w:sdtContent></w:sdt>"
        )
    }

    fn input(body: &str) -> Input {
        Input {
            xml: format!("<w:document xmlns:w='{WML_NS}'><w:body>{body}</w:body></w:document>"),
            styles: source::Styles::default(),
        }
    }

    #[test]
    fn long_toc_reuses_bindings_with_header_and_footer() -> Result<()> {
        let rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let links = format!(
            "<Relationships xmlns='{}'>
                <Relationship Id='h' Type='{rel}/header' Target='header1.xml'/>
                <Relationship Id='f' Type='{rel}/footer' Target='footer1.xml'/>
             </Relationships>",
            package::PACKAGE_RELS_NS
        );
        let header = format!("<w:hdr xmlns:w='{WML_NS}'><w:p/></w:hdr>");
        let footer = format!("<w:ftr xmlns:w='{WML_NS}'><w:p/></w:ftr>");
        let section = format!(
            "<w:sectPr xmlns:r='{rel}'><w:headerReference w:type='default' r:id='h'/>
             <w:footerReference w:type='default' r:id='f'/></w:sectPr>"
        );
        let mut doc = input(&format!("{TOC}{}{section}", HEADING.repeat(120)));
        let engine = Engine::default();
        for _ in 0..MAX_PASSES {
            let (report, next) = engine.pass(&doc, true)?;
            if next == doc.xml {
                assert_eq!(report.fields[0].entries.len(), 120);
                assert!(report.diagnostics.is_empty());
                assert_eq!(next.matches("xmlns:").count(), 2);
                let parts = [
                    ("word/header1.xml", header.as_str()),
                    ("word/footer1.xml", footer.as_str()),
                ];
                let sections =
                    crate::header_footer_sections::resolve(&next, None, Some(&links), &parts);
                assert!(sections.is_ok(), "{sections:?}");
                return Ok(());
            }
            doc.xml = next;
        }
        Err(Error::DidNotConverge)
    }

    #[test]
    fn heading_target_follows_the_last_visible_leading_break_and_keeps_run_style() -> Result<()> {
        let engine = Engine::default();
        let hidden = "<w:r><w:rPr><w:vanish/></w:rPr><w:t>Hidden</w:t><w:br w:type='page'/></w:r>";
        let old = "<w:bookmarkStart w:id='7' w:name='_Toc7'/><w:bookmarkEnd w:id='7'/>";
        let style = "<w:rPr><w:b/><w:sz w:val='30'/></w:rPr>";
        let columns = "<w:sectPr><w:cols w:num='2'/></w:sectPr>";
        for (before, kind, page) in [
            ("", "page", 2),
            ("", "column", 1),
            ("<w:r><w:br w:type='page'/><w:tab/></w:r>", "column", 2),
        ] {
            for between in ["", "</w:r><w:r>"] {
                let body = format!(
                    "{TOC}<w:p><w:pPr><w:pStyle w:val='Heading1'/></w:pPr>{hidden}{before}{old}\
                     <w:r>{style}<w:br w:type='{kind}'/>{between}<w:t>Title</w:t></w:r></w:p>{columns}"
                );
                let mut doc = input(&body);
                let (before, original) = engine.pass(&doc, false)?;
                assert_eq!(original, doc.xml);
                assert_eq!(before.headings[0].bookmark, None);
                doc.xml = engine.pass(&doc, true)?.1;
                assert!(doc
                    .xml
                    .contains(&format!("<w:br w:type='{kind}'/></w:r><w:bookmarkStart ")));
                assert!(doc.xml.contains(hidden) && doc.xml.contains(old));
                assert_eq!(
                    doc.xml.matches(style).count(),
                    if between.is_empty() { 2 } else { 1 }
                );
                let (report, stable) = engine.pass(&doc, true)?;
                assert_eq!(stable, doc.xml);
                assert_eq!(report.headings[0].bookmark.as_deref(), Some("_Toc1"));
                assert_eq!(report.headings[0].page_number, page);
                let entry = &report.fields[0].entries[0];
                assert_eq!(entry.text, "Title");
                assert_eq!(entry.page_ref, report.headings[0].bookmark);
                assert_eq!(entry.page_number, Some(page));
                assert!(report.diagnostics.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn heading_reuses_bookmark_after_column_break_and_ignores_later_breaks() -> Result<()> {
        let engine = Engine::default();
        let heading = "<w:p><w:pPr><w:pStyle w:val='Heading1'/></w:pPr>\
            <w:r><w:br w:type='column'/></w:r>\
            <w:bookmarkStart w:id='9' w:name='_TocExisting'/>\
            <w:r><w:t>Title</w:t><w:br w:type='page'/><w:t>Suffix</w:t></w:r>\
            <w:bookmarkEnd w:id='9'/></w:p>";
        let mut doc = input(&format!("{TOC}{heading}"));
        doc.xml = engine.pass(&doc, true)?.1;
        assert!(doc.xml.contains(heading));
        let (report, stable) = engine.pass(&doc, true)?;
        assert_eq!(stable, doc.xml);
        assert_eq!(report.headings[0].bookmark.as_deref(), Some("_TocExisting"));
        assert_eq!(report.fields[0].entries[0].page_number, Some(2));
        Ok(())
    }

    #[test]
    fn generated_names_use_the_surviving_scope_and_leave_text_alone() -> Result<()> {
        let engine = Engine::default();
        let mut doc = input("");
        let heading = HEADING.replace("w:", "a:").replace("Title", "New w:title");
        let field = TOC.replace("<w:p>", &format!("<w:p xmlns:w='{WML_NS}'>"));
        doc.xml = format!(
            "<w:document xmlns:w='{WML_NS}' xmlns:a='{WML_NS}'>
             <a:body xmlns:w='urn:other'>{field}{heading}</a:body></w:document>"
        );
        doc.xml = engine.pass(&doc, true)?.1;
        assert!(doc.xml.contains("<a:bookmarkStart a:id="));
        assert!(doc.xml.contains("<a:fldChar a:fldCharType="));
        assert_eq!(doc.xml.matches("xmlns:w=").count(), 2);
        let (report, stable) = engine.pass(&doc, true)?;
        assert_eq!(report.fields[0].entries[0].text, "New w:title");
        assert_eq!(stable, doc.xml);
        Ok(())
    }

    #[test]
    fn default_namespace_shares_one_binding_without_overwriting_other_prefixes() -> Result<()> {
        let engine = Engine::default();
        let mut doc = input("");
        let field = TOC.replace("<w:p>", &format!("<w:p xmlns:w='{WML_NS}'>"));
        let heading = format!(
            "<p><pPr><pStyle xmlns:a='{WML_NS}' a:val='Heading1'/></pPr>
             <r><t>Title</t></r></p>"
        );
        for binding in ["", " xmlns:wToc='urn:other'"] {
            doc.xml = format!(
                "<document xmlns='{WML_NS}'><body{binding}>{field}{heading}{heading}\
                 </body></document>"
            );
            doc.xml = engine.pass(&doc, true)?.1;
            assert_eq!(doc.xml.matches("xmlns:wToc=").count(), 1);
            if binding.is_empty() {
                assert_eq!(doc.xml.matches("xmlns:").count(), 3);
            } else {
                assert!(doc.xml.contains(binding));
            }
            let (report, stable) = engine.pass(&doc, true)?;
            assert_eq!(report.headings[0].bookmark.as_deref(), Some("_Toc1"));
            assert_eq!(report.fields[0].entries.len(), 2);
            assert!(report.diagnostics.is_empty());
            assert_eq!(stable, doc.xml);
        }
        Ok(())
    }

    #[test]
    fn later_preserved_refs_reserve_split_and_uncached_targets() -> Result<()> {
        let refs = r#"<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r>
            <w:r><w:instrText> REF _Toc1 </w:instrText></w:r>
            <w:r><w:fldChar w:fldCharType="end"/></w:r>
            <w:r><w:fldChar w:fldCharType="begin" w:fldLock="1"/></w:r>
            <w:r><w:instrText> rE</w:instrText></w:r>
            <w:r><w:instrText>f "_To</w:instrText></w:r>
            <w:r><w:instrText>C2" \h </w:instrText></w:r>
            <w:r><w:fldChar w:fldCharType="separate"/></w:r>
            <w:r><w:t>REF _Toc3</w:t></w:r>
            <w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>"#;
        let engine = Engine::default();
        let mut doc = input(&format!("{TOC}{HEADING}{refs}"));
        doc.xml = engine.pass(&doc, true)?.1;
        assert!(doc.xml.contains(refs));
        let (report, stable) = engine.pass(&doc, true)?;
        assert_eq!(report.headings[0].bookmark.as_deref(), Some("_Toc3"));
        assert_eq!(
            report.fields[0].entries[0].page_ref,
            report.headings[0].bookmark
        );
        assert_eq!(stable, doc.xml);
        Ok(())
    }

    #[test]
    fn bookmark_names_anchors_and_page_refs_share_case_insensitive_keys() -> Result<()> {
        let cached = "<w:r><w:fldChar w:fldCharType='begin'/></w:r>
            <w:r><w:instrText> PAGEREF _TOC1 </w:instrText></w:r>
            <w:r><w:fldChar w:fldCharType='end'/></w:r>";
        let toc = TOC.replace("<w:r><w:t>Cached</w:t></w:r>", cached);
        let links = "<w:p><w:hyperlink w:anchor=' _toc2 '/>
            <w:bookmarkStart w:id='9' w:name='_TOc3'/><w:bookmarkEnd w:id='9'/></w:p>";
        let doc = input(&format!("{toc}{HEADING}{links}"));
        let (report, _) = Engine::default().pass(&doc, true)?;
        assert_eq!(report.headings[0].bookmark.as_deref(), Some("_Toc4"));
        Ok(())
    }

    #[test]
    fn content_locks_preserve_the_whole_field_and_report_the_lock_location() -> Result<()> {
        let engine = Engine::default();
        for body in [
            control("sdtContentLocked", TOC),
            control("contentLocked", &control("unlocked", TOC)),
        ] {
            let doc = input(&body);
            let (before, _) = engine.pass(&doc, false)?;
            let (report, saved) = engine.pass(&doc, true)?;
            assert_eq!(saved, doc.xml);
            assert_eq!(report, before);
            let field = &report.fields[0];
            assert!(field.locked && field.dirty);
            assert_eq!(field.paragraphs, 0..2);
            assert_eq!(field.entries[0].text, "Cached");
            let lock = &report.diagnostics[0];
            assert_eq!(lock.problem, Problem::Locked);
            assert_eq!((lock.field, lock.paragraph), (0, 0));
            assert_eq!(Some(lock.byte), doc.xml.find("<w:lock"));
        }
        Ok(())
    }

    #[test]
    fn wrapper_lock_allows_refresh_beside_a_protected_field() -> Result<()> {
        let engine = Engine::default();
        let protected = control("contentLocked", TOC);
        let editable = control("sdtLocked", TOC);
        let mut doc = input(&format!("{protected}{editable}{HEADING}"));
        let (_, saved) = engine.pass(&doc, true)?;
        assert!(saved.contains(&protected));
        doc.xml = saved;
        let (report, stable) = engine.pass(&doc, true)?;
        assert_eq!(stable, doc.xml);
        assert!(report.fields[0].locked);
        let refreshed = &report.fields[1];
        assert!(!refreshed.locked && !refreshed.dirty);
        assert_eq!(refreshed.entries[0].text, "Title");
        Ok(())
    }

    #[test]
    fn ambiguous_control_locks_fail_closed() {
        let engine = Engine::default();
        for body in [
            control("unknown", TOC),
            control("unlocked", TOC)
                .replace("</w:sdtPr>", "<w:lock w:val='contentLocked'/></w:sdtPr>"),
        ] {
            assert!(matches!(
                engine.pass(&input(&body), true),
                Err(Error::Invalid { .. })
            ));
        }
    }

    #[test]
    fn refresh_never_installs_a_bookmark_inside_locked_content() -> Result<()> {
        let engine = Engine::default();
        let protected = control("contentLocked", &format!("{TOC}{HEADING}"));
        let doc = input(&protected);
        assert_eq!(engine.pass(&doc, true)?.1, doc.xml);
        let doc = input(&format!("{TOC}{protected}"));
        assert!(matches!(
            engine.pass(&doc, true),
            Err(Error::Invalid {
                reason: "locked heading needs a bookmark",
                ..
            })
        ));
        Ok(())
    }
}
