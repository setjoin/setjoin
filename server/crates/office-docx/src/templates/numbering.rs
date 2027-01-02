use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Level {
    pub start: u32,
    pub format: Option<String>,
    pub text: Option<String>,
    /// Deepest zero-based ancestor that triggers a restart. None means never restart.
    pub restart_after: Option<u8>,
    pub paragraph_style: Option<String>,
    pub properties: Formatting,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Override {
    pub start: Option<u32>,
    pub level: Option<Level>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ListInstance {
    pub abstract_id: u32,
    pub overrides: BTreeMap<u8, Override>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Numbering {
    pub definitions: BTreeMap<u32, BTreeMap<u8, Level>>,
    pub instances: BTreeMap<u32, ListInstance>,
    pub restart_after_break: BTreeSet<u32>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ListItem {
    pub num_id: u32,
    pub level: u8,
    pub counters: [Option<u32>; 9],
}

pub(super) type Counters = BTreeMap<u32, (usize, [Option<u32>; 9])>;

fn index(n: Node<'_, '_>) -> Result<u8> {
    let i = number(attr(n, "ilvl")?)?;
    if i > 8 {
        return Err(Error::Invalid("ilvl"));
    }
    Ok(i)
}

fn parse_level(n: Node<'_, '_>, i: u8, styles: &Styles) -> Result<Level> {
    let restart = value(n, "lvlRestart")?
        .map(number::<u8>)
        .transpose()?
        .unwrap_or(i);
    if index(n)? != i || restart > i {
        return Err(Error::Invalid("level"));
    }
    let paragraph_style = value(n, "pStyle")?;
    if let Some(id) = paragraph_style {
        styles.get(Kind::Paragraph, id)?;
    }
    if let Some(pr) = child(n, "rPr")? {
        if let Some(id) = value(pr, "rStyle")? {
            styles.get(Kind::Character, id)?;
        }
    }
    let mut properties = Formatting::new();
    if let Some(p) = child(n, "pPr")? {
        styles::properties(p, &mut properties)?;
    }
    Ok(Level {
        start: value(n, "start")?.map(number).transpose()?.unwrap_or(0),
        format: value(n, "numFmt")?.map(String::from),
        text: child(n, "lvlText")?
            .and_then(|c| c.attribute((W, "val")))
            .map(String::from),
        restart_after: restart.checked_sub(1),
        paragraph_style: paragraph_style.map(String::from),
        properties,
    })
}

impl Numbering {
    pub(super) fn parse(parts: &admission::Parts, styles: &Styles) -> Result<Self> {
        let mut model = Self::default();
        if let Some(text) = parts.xml.get(NUMBERING) {
            let doc = admission::parse(text)?;
            let root = doc.root_element();
            if !root.has_tag_name((W, "numbering")) {
                return Err(Error::Invalid("numbering"));
            }
            for n in children(root, "abstractNum") {
                let id = number(attr(n, "abstractNumId")?)?;
                if child(n, "numStyleLink")?.is_some() {
                    return Err(Error::Invalid("numStyleLink"));
                }
                if let Some(style) = value(n, "styleLink")? {
                    styles.get(Kind::Numbering, style)?;
                }
                let mut levels = BTreeMap::new();
                for l in children(n, "lvl") {
                    let i = index(l)?;
                    if levels.insert(i, parse_level(l, i, styles)?).is_some() {
                        return Err(Error::Invalid("duplicate level"));
                    }
                }
                if levels.is_empty() || model.definitions.insert(id, levels).is_some() {
                    return Err(Error::Invalid("abstractNum"));
                }
                if flag(
                    n.attribute((
                        "http://schemas.microsoft.com/office/word/2012/wordml",
                        "restartNumberingAfterBreak",
                    ))
                    .unwrap_or("0"),
                )? {
                    model.restart_after_break.insert(id);
                }
            }
            for n in children(root, "num") {
                let id = number(attr(n, "numId")?)?;
                let abstract_id = number(attr(required(n, "abstractNumId")?, "val")?)?;
                let levels = model
                    .definitions
                    .get(&abstract_id)
                    .ok_or_else(|| missing("abstractNum", abstract_id))?;
                let mut overrides = BTreeMap::new();
                for o in children(n, "lvlOverride") {
                    let i = index(o)?;
                    let change = Override {
                        start: value(o, "startOverride")?.map(number).transpose()?,
                        level: child(o, "lvl")?
                            .map(|l| parse_level(l, i, styles))
                            .transpose()?,
                    };
                    if !levels.contains_key(&i) || overrides.insert(i, change).is_some() {
                        return Err(Error::Invalid("lvlOverride"));
                    }
                }
                if id == 0
                    || model
                        .instances
                        .insert(
                            id,
                            ListInstance {
                                abstract_id,
                                overrides,
                            },
                        )
                        .is_some()
                {
                    return Err(Error::Invalid("numId"));
                }
            }
        }
        for props in styles
            .definitions
            .values()
            .map(|s| &s.properties)
            .chain([&styles.document_defaults])
        {
            if let Some(v) = props.get("numPr.numId") {
                let id = number(v)?;
                if id != 0 {
                    model.instance(id)?;
                }
            }
        }
        Ok(model)
    }

    fn instance(&self, id: u32) -> Result<&ListInstance> {
        self.instances.get(&id).ok_or_else(|| missing("numId", id))
    }

    pub fn level(&self, id: u32, i: u8) -> Result<&Level> {
        let list = self.instance(id)?;
        list.overrides
            .get(&i)
            .and_then(|o| o.level.as_ref())
            .or_else(|| self.definitions.get(&list.abstract_id)?.get(&i))
            .ok_or_else(|| missing("level", i))
    }

    pub(super) fn advance(
        &self,
        styles: &Styles,
        p: &Paragraph,
        section: usize,
        state: &mut Counters,
    ) -> Result<Option<ListItem>> {
        // Read only the inherited list ID. A large shared style must
        // never be cloned into every paragraph during admission.
        let mut id = None;
        let chain = styles.chain(Kind::Paragraph, p.style.as_deref())?;
        for props in std::iter::once(&styles.document_defaults)
            .chain(
                chain
                    .iter()
                    .filter_map(|id| styles.definitions.get(*id).map(|s| &s.properties)),
            )
            .chain([&p.direct])
        {
            if let Some(v) = props.get("numPr.numId") {
                id = Some(number(v)?);
            }
        }
        let Some(num_id) = id.filter(|id| *id != 0) else {
            return Ok(None);
        };
        let list = self.instance(num_id)?;
        // A paragraph style's numPr does not supply ilvl. Use an explicit
        // paragraph level first, then the closest matching lvl/pStyle.
        let level = if let Some(v) = p.direct.get("numPr.ilvl") {
            number(v)?
        } else {
            chain
                .iter()
                .rev()
                .find_map(|id| {
                    (0..9).find(|&i| {
                        self.level(num_id, i)
                            .is_ok_and(|l| l.paragraph_style.as_deref() == Some(*id))
                    })
                })
                .unwrap_or(0)
        };
        let definition = self.level(num_id, level)?;
        let (last, counters) = state.entry(num_id).or_default();
        if section != *last && self.restart_after_break.contains(&list.abstract_id) {
            *counters = [None; 9];
        }
        *last = section;
        let start = list
            .overrides
            .get(&level)
            .and_then(|o| o.start)
            .unwrap_or(definition.start);
        let current = counters
            .get_mut(usize::from(level))
            .ok_or(Error::Invalid("ilvl"))?;
        *current = Some(match current {
            Some(previous) => previous.checked_add(1).ok_or(Error::Limit("counter"))?,
            None => start,
        });
        for i in level + 1..9 {
            if self
                .level(num_id, i)
                .is_ok_and(|l| l.restart_after.is_some_and(|r| level <= r))
            {
                counters[usize::from(i)] = None;
            }
        }
        Ok(Some(ListItem {
            num_id,
            level,
            counters: *counters,
        }))
    }
}
