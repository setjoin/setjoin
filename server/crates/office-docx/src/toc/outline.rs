use super::*;
use std::collections::BTreeSet;

struct Bookmarks<'a> {
    reserved: BTreeSet<&'a str>,
    duplicates: BTreeSet<&'a str>,
    used: BTreeSet<u32>,
    ends: BTreeMap<u32, usize>,
    next: u32,
}

fn id(n: Node<'_, '_>) -> Option<u32> {
    attr(n, "id")?.parse().ok()
}

impl<'a> Bookmarks<'a> {
    fn collect(body: Node<'a, '_>, fields: &'a [Field]) -> Self {
        let mut result = Self {
            reserved: BTreeSet::new(),
            duplicates: BTreeSet::new(),
            used: BTreeSet::new(),
            ends: BTreeMap::new(),
            next: 1,
        };
        let mut repeated = BTreeSet::new();
        let mut links = Vec::new();
        for n in body
            .descendants()
            .filter(|n| n.tag_name().namespace() == Some(WML_NS))
        {
            match n.tag_name().name() {
                "bookmarkStart" => {
                    if let Some(name) = attr(n, "name") {
                        if !result.reserved.insert(name) {
                            result.duplicates.insert(name);
                        }
                    }
                    if let Some(key) = id(n) {
                        if !result.used.insert(key) {
                            repeated.insert(key);
                        }
                    }
                }
                "bookmarkEnd" => {
                    if let Some(key) = id(n) {
                        if result.ends.insert(key, n.range().start).is_some() {
                            repeated.insert(key);
                        }
                    }
                }
                "hyperlink" => links.extend(attr(n, "anchor")),
                _ => {}
            }
        }
        result.used.extend(result.ends.keys());
        for key in repeated {
            result.ends.remove(&key);
        }
        // Never recycle a deleted target still referenced by another field.
        result.reserved.extend(links);
        result.reserved.extend(
            fields
                .iter()
                .flat_map(|f| &f.entries)
                .filter_map(|e| e.page_ref.as_deref()),
        );
        result
    }

    fn existing(&self, p: Node<'_, '_>, after: usize) -> Option<String> {
        for n in p
            .children()
            .filter(|n| n.has_tag_name((WML_NS, "bookmarkStart")))
        {
            if let (Some(name), Some(end)) =
                (attr(n, "name"), id(n).and_then(|k| self.ends.get(&k)))
            {
                if name.starts_with("_Toc")
                    && n.range().start >= after
                    && name.len() <= 40
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && !self.duplicates.contains(name)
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
            if !self.used.contains(&key) && !self.reserved.contains(name.as_str()) {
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
        let style = input.styles.get(id);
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
        let conflicting_link = p
            .children()
            .filter(|n| n.has_tag_name((WML_NS, "hyperlink")))
            .find(|&n| attr(n, "anchor") != item.hyperlink.as_deref());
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
                .or_else(|| child(p, "hyperlink"))
                .or_else(|| {
                    p.descendants()
                        .rfind(|n| n.has_tag_name((WML_NS, "instrText")))
                })
                .unwrap_or(p)
                .range()
                .start,
            target: target.cloned(),
            problem,
        });
    }
}

fn leading_break<'a, 'i>(p: Node<'a, 'i>) -> Option<Node<'a, 'i>> {
    p.descendants()
        .take_while(|n| {
            !n.has_tag_name((WML_NS, "t")) || n.text().is_none_or(|s| s.trim().is_empty())
        })
        .filter(|n| n.has_tag_name((WML_NS, "br")) && attr(*n, "type") == Some("page"))
        .last()
}

fn bookmark_xml(xml: &str, p: Node<'_, '_>, id: u32, name: &str) -> Result<String> {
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
    // The jump must land on the same page as the first title text. If the
    // break shares its run, split it and retain the exact run formatting.
    if let Some(br) = leading_break(p) {
        let run = br
            .parent()
            .filter(|r| r.parent() == Some(p) && r.has_tag_name((WML_NS, "r")))
            .ok_or(invalid(br, "nested heading break"))?;
        if br.next_sibling_element().is_some() {
            let (opening, qname) =
                crate::model::opening_tag(&xml[run.range()]).ok_or(invalid(run, "run"))?;
            close_run = format!("</{qname}>");
            open_run = opening;
            if let Some(props) = child(run, "rPr") {
                open_run.push_str(&xml[props.range()]);
            }
            start = br.range().end - p.range().start;
        } else {
            start = run.range().end - p.range().start;
        }
    }
    Ok(format!(
        "{}{close_run}<w:bookmarkStart xmlns:w=\"{WML_NS}\" w:id=\"{id}\" w:name=\"{name}\"/>\
         {open_run}{}<w:bookmarkEnd xmlns:w=\"{WML_NS}\" w:id=\"{id}\"/>{}",
        &raw[..start],
        &raw[start..end],
        &raw[end..]
    ))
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
) -> Result<(Report, String)> {
    let locks = content_locks(body)?;
    let content_lock = |i: usize| {
        paragraphs[i]
            .ancestors()
            .filter(|n| n.has_tag_name((WML_NS, "sdt")))
            .find_map(|n| locks.get(&n.range().start).copied())
    };
    let mut books = Bookmarks::collect(body, &fields);
    let mut changes = Changes::default();
    let mut headings = Vec::new();
    let mut candidates = Vec::new();
    let mut diagnostics = Vec::new();
    let (layout, placements) = source::layout(engine, body, paragraphs)?;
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
        let text = source::text(p).trim().replace(['\n', '\t', '\r'], " ");
        if text.is_empty() {
            continue;
        }
        if headings.len() >= MAX_HEADINGS {
            return Err(Error::Limit("headings"));
        }
        let page = &layout.pages[layout.paragraphs[placements[paragraph]].first_page_index];
        let mut bookmark = books.existing(p, leading_break(p).map_or(0, |br| br.range().end));
        if write && bookmark.is_none() && content_lock(paragraph).is_none() {
            let (id, name) = books.allocate();
            changes.replace(p.range(), bookmark_xml(&input.xml, p, id, &name)?)?;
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
        diagnose(index, field, lock, paragraphs, &targets, &mut diagnostics);
        if write && !field.locked {
            count += entries.len();
            if count > MAX_ENTRIES {
                return Err(Error::Limit("entries"));
            }
            let start = paragraphs[field.paragraphs.start].range().start;
            let end = paragraphs[field.paragraphs.end - 1].range().end;
            changes.replace(start..end, fields::render(&field.instruction, &entries)?)?;
        }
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
            styles: source::Styles::new(),
        }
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
