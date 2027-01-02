use super::*;

#[derive(Debug, PartialEq, Eq)]
pub struct Columns {
    pub count: u8,
    pub space: Option<u32>,
    pub separator: bool,
    /// Unequal columns as (width, following space) in twips.
    pub widths: Vec<(u32, Option<u32>)>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Section {
    pub paragraphs: std::ops::Range<usize>,
    pub break_type: Option<String>,
    pub columns: Option<Columns>,
    pub margins: BTreeMap<String, i32>,
    /// Explicit default, even and first bindings. Omission links to previous.
    pub headers: BTreeMap<String, String>,
    pub footers: BTreeMap<String, String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ContentControl {
    pub id: i32,
    pub tag: Option<String>,
    pub alias: Option<String>,
    pub lock: Option<String>,
    pub section: usize,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Paragraph {
    pub section: usize,
    /// Index of the innermost containing table, if any.
    pub table: Option<usize>,
    pub style: Option<String>,
    pub direct: Formatting,
    pub runs: Vec<(Option<String>, Formatting)>,
    pub list: Option<ListItem>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Structure {
    pub sections: Vec<Section>,
    pub controls: Vec<ContentControl>,
    pub tables: Vec<(Option<String>, Formatting)>,
    pub paragraphs: Vec<Paragraph>,
}

fn columns(n: Node<'_, '_>) -> Result<Columns> {
    let count = number(n.attribute((W, "num")).unwrap_or("1"))?;
    let equal = flag(n.attribute((W, "equalWidth")).unwrap_or("1"))?;
    let mut widths = Vec::new();
    for col in children(n, "col") {
        let width = number(attr(col, "w")?)?;
        if width == 0 {
            return Err(Error::Invalid("column width"));
        }
        widths.push((width, col.attribute((W, "space")).map(number).transpose()?));
    }
    if !(1..=45).contains(&count) || widths.len() != if equal { 0 } else { usize::from(count) } {
        return Err(Error::Invalid("columns"));
    }
    Ok(Columns {
        count,
        widths,
        space: n.attribute((W, "space")).map(number).transpose()?,
        separator: flag(n.attribute((W, "sep")).unwrap_or("0"))?,
    })
}

fn section(n: Node<'_, '_>, parts: &admission::Parts) -> Result<Section> {
    let mut s = Section {
        columns: child(n, "cols")?.map(columns).transpose()?,
        break_type: value(n, "type")?.map(String::from),
        ..Default::default()
    };
    if !matches!(
        s.break_type.as_deref(),
        None | Some("continuous" | "nextPage" | "evenPage" | "oddPage" | "nextColumn")
    ) {
        return Err(Error::Invalid("break type"));
    }
    if let Some(m) = child(n, "pgMar")? {
        for name in [
            "top", "bottom", "left", "right", "header", "footer", "gutter",
        ] {
            if let Some(v) = m.attribute((W, name)) {
                let margin = number(v)?;
                if margin < 0 && !matches!(name, "top" | "bottom") {
                    return Err(Error::Invalid("margin"));
                }
                s.margins.insert(name.into(), margin);
            }
        }
    }
    for (name, prefix, map) in [
        ("headerReference", "word/header", &mut s.headers),
        ("footerReference", "word/footer", &mut s.footers),
    ] {
        for link in children(n, name) {
            let kind = attr(link, "type")?;
            let id = link.attribute((REL, "id")).ok_or(Error::Invalid("r:id"))?;
            let path = parts
                .links
                .get(id)
                .ok_or_else(|| missing("header/footer", id))?;
            if !path.starts_with(prefix)
                || !matches!(kind, "default" | "first" | "even")
                || map.insert(kind.into(), id.into()).is_some()
            {
                return Err(Error::Invalid("header/footer linkage"));
            }
        }
    }
    Ok(s)
}

pub(super) fn control_lock<'a>(n: Node<'a, 'a>) -> Result<Option<&'a str>> {
    let lock = value(required(n, "sdtPr")?, "lock")?;
    if !matches!(
        lock,
        None | Some("unlocked" | "sdtLocked" | "contentLocked" | "sdtContentLocked")
    ) {
        return Err(Error::Invalid("lock"));
    }
    Ok(lock)
}

fn formatting(
    n: Node<'_, '_>,
    group: &'static str,
    reference: &'static str,
    kind: Kind,
    styles: &Styles,
) -> Result<(Option<String>, Formatting)> {
    let mut direct = Formatting::new();
    let mut style = None;
    if let Some(pr) = child(n, group)? {
        if let Some(id) = value(pr, reference)? {
            styles.get(kind, id)?;
            style = Some(id.into());
        }
        styles::properties(pr, &mut direct)?;
    }
    Ok((style, direct))
}

impl Structure {
    pub(super) fn parse(
        parts: &admission::Parts,
        styles: &Styles,
        numbering: &Numbering,
    ) -> Result<Self> {
        let doc = admission::parse(parts.text(DOCUMENT_PART)?)?;
        let root = doc.root_element();
        if !root.has_tag_name((W, "document")) {
            return Err(Error::Invalid("document"));
        }
        let body = required(root, "body")?;
        let tail = child(body, "sectPr")?;
        if tail.is_some_and(|s| s.next_sibling_element().is_some()) {
            return Err(Error::Invalid("final section"));
        }
        let mut model = Self::default();
        let mut ids = BTreeSet::new();
        let mut counters = numbering::Counters::new();
        let mut tables = BTreeMap::new();
        let mut start = 0;
        for n in body
            .descendants()
            .filter(|n| n.tag_name().namespace() == Some(W))
        {
            let section_index = model.sections.len();
            match n.tag_name().name() {
                "tbl" => {
                    tables.insert(n.range().start, model.tables.len());
                    model
                        .tables
                        .push(formatting(n, "tblPr", "tblStyle", Kind::Table, styles)?);
                }
                "p" => {
                    if n.ancestors().skip(1).any(|c| c.has_tag_name((W, "p"))) {
                        return Err(Error::Invalid("nested paragraph"));
                    }
                    let (style, direct) = formatting(n, "pPr", "pStyle", Kind::Paragraph, styles)?;
                    let table = n
                        .ancestors()
                        .find_map(|a| tables.get(&a.range().start))
                        .copied();
                    if model.paragraphs.len() >= 65536 {
                        return Err(Error::Limit("paragraphs"));
                    }
                    let mut p = Paragraph {
                        section: section_index,
                        style,
                        direct,
                        table,
                        ..Default::default()
                    };
                    p.list = numbering.advance(styles, &p, section_index, &mut counters)?;
                    model.paragraphs.push(p);
                }
                "r" => {
                    if !n.ancestors().any(|a| a.has_tag_name((W, "p"))) {
                        return Err(Error::Invalid("orphan run"));
                    }
                    let run = formatting(n, "rPr", "rStyle", Kind::Character, styles)?;
                    model
                        .paragraphs
                        .last_mut()
                        .ok_or(Error::Invalid("paragraph"))?
                        .runs
                        .push(run);
                }
                "rStyle" => {
                    // Content controls can reference character styles outside a run.
                    styles.get(Kind::Character, attr(n, "val")?)?;
                }
                "sdt" => {
                    let pr = required(n, "sdtPr")?;
                    required(n, "sdtContent")?;
                    let id = number(attr(required(pr, "id")?, "val")?)?;
                    if !ids.insert(id) {
                        return Err(Error::Invalid("duplicate control id"));
                    }
                    model.controls.push(ContentControl {
                        id,
                        // A paragraph's sectPr precedes its inline content.
                        section: if n.ancestors().any(|a| a.has_tag_name((W, "p"))) {
                            model
                                .paragraphs
                                .last()
                                .ok_or(Error::Invalid("paragraph"))?
                                .section
                        } else {
                            section_index
                        },
                        tag: value(pr, "tag")?.map(String::from),
                        alias: value(pr, "alias")?.map(String::from),
                        lock: control_lock(n)?.map(String::from),
                    });
                }
                "sectPr" => {
                    if Some(n) != tail {
                        let pr = n
                            .parent_element()
                            .filter(|a| a.has_tag_name((W, "pPr")))
                            .ok_or(Error::Invalid("section placement"))?;
                        if !pr.parent_element().is_some_and(|p| {
                            p.has_tag_name((W, "p")) && p.parent_element() == Some(body)
                        }) || child(pr, "sectPr")? != Some(n)
                        {
                            return Err(Error::Invalid("section placement"));
                        }
                    }
                    let mut s = section(n, parts)?;
                    s.paragraphs = start..model.paragraphs.len();
                    start = s.paragraphs.end;
                    model.sections.push(s);
                }
                _ => {}
            }
        }
        if tail.is_none() {
            model.sections.push(Section {
                paragraphs: start..model.paragraphs.len(),
                ..Default::default()
            });
        }
        Ok(model)
    }
}
