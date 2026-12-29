use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Paragraph,
    Character,
    Table,
    Numbering,
}

/// Leaf properties keyed by group, name and (for compound values) attribute.
/// For example, "rPr.b", "pPr.spacing.after" and "tblPr.tblW.w".
pub type Formatting = BTreeMap<String, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Style {
    pub kind: Kind,
    pub based_on: Option<String>,
    pub link: Option<String>,
    pub next: Option<String>,
    pub properties: Formatting,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Styles {
    pub defaults: BTreeMap<Kind, String>,
    pub document_defaults: Formatting,
    pub definitions: BTreeMap<String, Style>,
}

fn toggle(key: &str) -> bool {
    matches!(
        key,
        "rPr.b"
            | "rPr.i"
            | "rPr.bCs"
            | "rPr.iCs"
            | "rPr.caps"
            | "rPr.smallCaps"
            | "rPr.strike"
            | "rPr.vanish"
            | "rPr.outline"
            | "rPr.shadow"
            | "rPr.emboss"
            | "rPr.imprint"
    )
}

pub(super) fn properties(n: Node<'_, '_>, out: &mut Formatting) -> Result<()> {
    let group = n.tag_name().name();
    let mut seen = BTreeSet::new();
    for p in n.children().filter(Node::is_element) {
        if p.tag_name().namespace() != Some(W) {
            continue;
        }
        let name = p.tag_name().name();
        if !seen.insert(name) {
            return Err(Error::Invalid("duplicate property"));
        }
        if matches!(name, "sectPr" | "pStyle" | "rStyle" | "tblStyle" | "rPr") {
            continue;
        }
        if name == "numPr" {
            for field in ["numId", "ilvl"] {
                if let Some(v) = value(p, field)? {
                    if field == "ilvl" && number::<u8>(v)? > 8 {
                        return Err(Error::Invalid("ilvl"));
                    }
                    out.insert(format!("numPr.{field}"), v.to_owned());
                }
            }
            continue;
        }
        if p.children().any(|c| c.is_element()) {
            continue;
        }
        let key = format!("{group}.{name}");
        if toggle(&key) {
            flag(p.attribute((W, "val")).unwrap_or("1"))?;
        }
        let mut has_word_attribute = false;
        for a in p.attributes().filter(|a| a.namespace() == Some(W)) {
            let attr_key = if a.name() == "val" {
                key.clone()
            } else {
                format!("{key}.{}", a.name())
            };
            out.insert(attr_key, a.value().to_owned());
            has_word_attribute = true;
        }
        if !has_word_attribute {
            out.insert(key, "1".into());
        }
        if out.len() > 256 {
            return Err(Error::Limit("properties"));
        }
    }
    Ok(())
}

impl Styles {
    pub(super) fn parse(parts: &admission::Parts) -> Result<Self> {
        let doc = admission::parse(parts.text(STYLES)?)?;
        let root = doc.root_element();
        if !root.has_tag_name((W, "styles")) {
            return Err(Error::Invalid("styles"));
        }
        let mut styles = Self::default();
        if let Some(d) = child(root, "docDefaults")? {
            for (wrapper, group) in [("pPrDefault", "pPr"), ("rPrDefault", "rPr")] {
                if let Some(w) = child(d, wrapper)? {
                    if let Some(n) = child(w, group)? {
                        properties(n, &mut styles.document_defaults)?;
                    }
                }
            }
        }
        for n in children(root, "style") {
            let id = attr(n, "styleId")?;
            if id.len() > 128 {
                return Err(Error::Limit("style id"));
            }
            let kind = match attr(n, "type")? {
                "paragraph" => Kind::Paragraph,
                "character" => Kind::Character,
                "table" => Kind::Table,
                "numbering" => Kind::Numbering,
                _ => return Err(Error::Invalid("style type")),
            };
            if flag(n.attribute((W, "default")).unwrap_or("0"))?
                && styles.defaults.insert(kind, id.into()).is_some()
            {
                return Err(Error::Invalid("duplicate default"));
            }
            let mut style = Style {
                kind,
                based_on: value(n, "basedOn")?.map(String::from),
                link: value(n, "link")?.map(String::from),
                next: value(n, "next")?.map(String::from),
                properties: Formatting::new(),
            };
            for group in ["pPr", "rPr", "tblPr", "trPr", "tcPr"] {
                if let Some(p) = child(n, group)? {
                    properties(p, &mut style.properties)?;
                }
            }
            if styles.definitions.insert(id.into(), style).is_some() {
                return Err(Error::Invalid("duplicate style"));
            }
            if styles.definitions.len() > 4096 {
                return Err(Error::Limit("styles"));
            }
        }
        for (id, s) in &styles.definitions {
            styles.chain(s.kind, Some(id))?;
            if let Some(link) = &s.link {
                let paired = match s.kind {
                    Kind::Paragraph => Kind::Character,
                    Kind::Character => Kind::Paragraph,
                    _ => return Err(Error::Invalid("linked style")),
                };
                styles.get(paired, link)?;
            }
            if let Some(next) = &s.next {
                styles.get(Kind::Paragraph, next)?;
            }
        }
        if let Some(text) = parts.xml.get(crate::package::SETTINGS_PART) {
            let settings = admission::parse(text)?;
            for (name, kind) in [
                ("defaultTableStyle", Kind::Table),
                ("clickAndTypeStyle", Kind::Paragraph),
            ] {
                if let Some(id) = value(settings.root_element(), name)? {
                    styles.get(kind, id)?;
                }
            }
        }
        // Header/footer text stays opaque during editing, but its references
        // must still resolve after replacing the style sheet.
        for (path, text) in &parts.xml {
            if admission::header_footer(path).is_some() {
                let part = admission::parse(text)?;
                for n in part
                    .descendants()
                    .filter(|n| n.tag_name().namespace() == Some(W))
                {
                    let kind = match n.tag_name().name() {
                        "pStyle" => Kind::Paragraph,
                        "rStyle" => Kind::Character,
                        "tblStyle" => Kind::Table,
                        _ => continue,
                    };
                    styles.get(kind, attr(n, "val")?)?;
                }
            }
        }
        Ok(styles)
    }

    pub(super) fn get(&self, kind: Kind, id: &str) -> Result<&Style> {
        let s = self
            .definitions
            .get(id)
            .ok_or_else(|| missing("style", id))?;
        if s.kind != kind {
            return Err(Error::Invalid("style kind"));
        }
        Ok(s)
    }

    /// Root first. Only basedOn participates in inheritance.
    pub fn chain<'a>(&'a self, kind: Kind, id: Option<&'a str>) -> Result<Vec<&'a str>> {
        let mut current = id.or_else(|| self.defaults.get(&kind).map(String::as_str));
        let mut ids = Vec::new();
        while let Some(key) = current {
            if ids.contains(&key) {
                return Err(Error::InheritanceCycle(key.into()));
            }
            if ids.len() >= 32 {
                return Err(Error::Limit("basedOn"));
            }
            ids.push(key);
            current = self.get(kind, key)?.based_on.as_deref();
        }
        ids.reverse();
        Ok(ids)
    }

    pub(super) fn layer(&self, kind: Kind, id: Option<&str>, out: &mut Formatting) -> Result<()> {
        for key in self.chain(kind, id)? {
            for (name, v) in &self.get(kind, key)?.properties {
                // OOXML toggle properties invert inherited state only inside styles.
                if toggle(name) {
                    if flag(v)? {
                        let previous = out.get(name).map(|s| flag(s)).transpose()?.unwrap_or(false);
                        out.insert(name.clone(), if previous { "0" } else { "1" }.into());
                    }
                } else {
                    out.insert(name.clone(), v.clone());
                }
            }
        }
        Ok(())
    }

    pub fn resolve(&self, kind: Kind, id: Option<&str>, direct: &Formatting) -> Result<Formatting> {
        let mut result = self.document_defaults.clone();
        self.layer(kind, id, &mut result)?;
        result.extend(direct.clone());
        Ok(result)
    }
}

impl TemplateDocument {
    /// Resolve a body paragraph or one of its runs, using zero-based indices.
    pub fn effective(&self, paragraph: usize, run: Option<usize>) -> Result<Formatting> {
        let p = self
            .structure
            .paragraphs
            .get(paragraph)
            .ok_or(Error::Invalid("paragraph"))?;
        let mut result = self.styles.document_defaults.clone();
        if let Some(index) = p.table {
            let (style, direct) = self
                .structure
                .tables
                .get(index)
                .ok_or(Error::Invalid("table"))?;
            self.styles
                .layer(Kind::Table, style.as_deref(), &mut result)?;
            result.extend(direct.clone());
        }
        if let Some(item) = &p.list {
            let level = self.numbering.level(item.num_id, item.level)?;
            result.extend(level.properties.clone());
        }
        self.styles
            .layer(Kind::Paragraph, p.style.as_deref(), &mut result)?;
        result.extend(p.direct.clone());
        if let Some(item) = &p.list {
            result.insert("numPr.ilvl".into(), item.level.to_string());
        }
        if let Some(index) = run {
            let (id, direct) = p.runs.get(index).ok_or(Error::Invalid("run"))?;
            self.styles
                .layer(Kind::Character, id.as_deref(), &mut result)?;
            result.extend(direct.clone());
        }
        Ok(result)
    }
}
