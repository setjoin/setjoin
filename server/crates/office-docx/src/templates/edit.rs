use super::*;
use admission::Parts;

#[derive(Clone, Copy, Debug)]
pub enum Target<'a> {
    Style(&'a str),
    Run { paragraph: usize, run: usize },
}

#[derive(Clone, Copy, Debug)]
pub enum Change<'a> {
    /// Import only validated style definitions and defaults from a DOCX or DOTX.
    Template(&'a [u8]),
    /// In a definition, true toggles inherited bold. On a run it sets bold.
    Bold {
        target: Target<'a>,
        value: bool,
    },
    FontSize {
        target: Target<'a>,
        half_points: u16,
    },
    ListStart {
        num_id: u32,
        level: u8,
        start: u32,
    },
    EqualColumns {
        section: usize,
        count: u8,
        space: u32,
    },
    SectionBreak {
        section: usize,
        kind: &'a str,
    },
}

fn insert(text: &str, parent: Node<'_, '_>, before: &[&str], fragment: &str) -> Result<String> {
    let mut out = text.to_owned();
    let range = parent.range();
    let raw = &text[range.clone()];
    if raw.ends_with("/>") {
        let (open, qname) = crate::model::opening_tag(raw).ok_or(Error::Invalid("start tag"))?;
        out.replace_range(range, &format!("{open}{fragment}</{qname}>"));
    } else {
        let end = raw.rfind("</").ok_or(Error::Invalid("end tag"))? + range.start;
        let at = parent
            .children()
            .find(|c| {
                c.is_element() && (before.contains(&"*") || before.contains(&c.tag_name().name()))
            })
            .map_or(end, |c| c.range().start);
        out.insert_str(at, fragment);
    }
    Ok(out)
}

// Insertions declare a local prefix to survive custom and shadowed bindings.
// Refuse replacing unmodeled attributes/children instead of discarding them.
fn set(
    text: &str,
    parent: Node<'_, '_>,
    name: &'static str,
    attrs: &str,
    before: &[&str],
) -> Result<String> {
    let fragment = format!(r#"<w:{name} xmlns:w="{W}" w:{attrs}/>"#);
    if let Some(old) = child(parent, name)? {
        if old.has_children()
            || old.attributes().any(|a| {
                a.namespace() != Some(W)
                    || if name == "cols" {
                        !matches!(a.name(), "num" | "space" | "equalWidth")
                    } else {
                        a.name() != "val"
                    }
            })
        {
            return Err(Error::Invalid("unsupported replacement"));
        }
        let mut out = text.to_owned();
        out.replace_range(old.range(), &fragment);
        return Ok(out);
    }
    insert(text, parent, before, &fragment)
}

fn format_target(text: &str, target: Target<'_>, name: &'static str, val: u16) -> Result<String> {
    let doc = admission::parse(text)?;
    let root = doc.root_element();
    let n = match target {
        Target::Style(id) => children(root, "style")
            .find(|n| n.attribute((W, "styleId")) == Some(id))
            .ok_or_else(|| missing("style", id))?,
        Target::Run { paragraph, run } => {
            let p = required(root, "body")?
                .descendants()
                .filter(|n| n.has_tag_name((W, "p")))
                .nth(paragraph)
                .ok_or(Error::Invalid("paragraph"))?;
            let r = p
                .descendants()
                .filter(|n| n.has_tag_name((W, "r")))
                .nth(run)
                .ok_or(Error::Invalid("run"))?;
            for sdt in r.ancestors().filter(|n| n.has_tag_name((W, "sdt"))) {
                if matches!(
                    structure::control_lock(sdt)?,
                    Some("contentLocked" | "sdtContentLocked")
                ) {
                    return Err(Error::Locked);
                }
            }
            r
        }
    };
    if let Some(pr) = child(n, "rPr")? {
        let later = [
            "bCs",
            "i",
            "iCs",
            "caps",
            "smallCaps",
            "strike",
            "dstrike",
            "outline",
            "shadow",
            "emboss",
            "imprint",
            "noProof",
            "snapToGrid",
            "vanish",
            "webHidden",
            "color",
            "spacing",
            "w",
            "kern",
            "position",
            "sz",
            "szCs",
            "highlight",
            "u",
            "effect",
            "bdr",
            "shd",
            "fitText",
            "vertAlign",
            "rtl",
            "cs",
            "em",
            "lang",
            "eastAsianLayout",
            "specVanish",
            "oMath",
        ];
        let before = if name == "b" {
            &later[..]
        } else {
            &later[21..]
        };
        set(text, pr, name, &format!(r#"val="{val}""#), before)
    } else {
        let before: &[&str] = if matches!(target, Target::Style(_)) {
            &["tblPr", "trPr", "tcPr", "tblStylePr"]
        } else {
            &["*"]
        };
        insert(
            text,
            n,
            before,
            &format!(r#"<w:rPr xmlns:w="{W}"><w:{name} w:val="{val}"/></w:rPr>"#),
        )
    }
}

fn list_start(text: &str, num_id: u32, level: u8, start: u32) -> Result<String> {
    let doc = admission::parse(text)?;
    let list = children(doc.root_element(), "num")
        .find(|n| n.attribute((W, "numId")).and_then(|v| v.parse().ok()) == Some(num_id))
        .ok_or_else(|| missing("numId", num_id))?;
    if let Some(o) = children(list, "lvlOverride")
        .find(|o| o.attribute((W, "ilvl")).and_then(|v| v.parse().ok()) == Some(level))
    {
        return set(
            text,
            o,
            "startOverride",
            &format!(r#"val="{start}""#),
            &["lvl"],
        );
    }
    insert(
        text,
        list,
        &[],
        &format!(
            r#"<w:lvlOverride xmlns:w="{W}" w:ilvl="{level}"><w:startOverride w:val="{start}"/></w:lvlOverride>"#
        ),
    )
}

fn section_edit(text: &str, index: usize, change: Change<'_>) -> Result<String> {
    let doc = admission::parse(text)?;
    let body = required(doc.root_element(), "body")?;
    let sections = body.descendants().filter(|n| n.has_tag_name((W, "sectPr")));
    let later = [
        "pgSz",
        "pgMar",
        "paperSrc",
        "pgBorders",
        "lnNumType",
        "pgNumType",
        "cols",
        "formProt",
        "vAlign",
        "noEndnote",
        "titlePg",
        "textDirection",
        "bidi",
        "rtlGutter",
        "docGrid",
        "printerSettings",
    ];
    let (name, attrs, before) = match change {
        Change::EqualColumns { count, space, .. } => (
            "cols",
            format!(r#"num="{count}" w:space="{space}""#),
            &later[7..],
        ),
        Change::SectionBreak {
            kind: kind @ ("continuous" | "nextPage" | "oddPage" | "evenPage" | "nextColumn"),
            ..
        } => ("type", format!(r#"val="{kind}""#), &later[..]),
        _ => return Err(Error::Invalid("break")),
    };
    if let Some(s) = sections.clone().nth(index) {
        set(text, s, name, &attrs, before)
    } else if index == sections.count() && child(body, "sectPr")?.is_none() {
        insert(
            text,
            body,
            &[],
            &format!(r#"<w:sectPr xmlns:w="{W}"><w:{name} w:{attrs}/></w:sectPr>"#),
        )
    } else {
        Err(Error::Invalid("section"))
    }
}

pub(super) fn replacement(bytes: &[u8], change: Change<'_>) -> Result<(&'static str, String)> {
    let parts = Parts::read(bytes)?;
    match change {
        Change::Template(source) => {
            let donor = Parts::read(source)?;
            let styles = Styles::parse(&donor)?;
            let numbering = Numbering::parse(&donor, &styles)?;
            Structure::parse(&donor, &styles, &numbering)?;
            let text = donor.text(STYLES)?;
            let xml = admission::parse(text)?;
            let themed = xml.descendants().any(|n| {
                n.attributes()
                    .any(|a| a.name().to_ascii_lowercase().contains("theme"))
            });
            if themed && donor.text(admission::THEME)? != parts.text(admission::THEME)? {
                return Err(Error::Invalid("theme mismatch"));
            }
            if xml
                .descendants()
                .any(|n| n.has_tag_name((W, "numId")) && n.attribute((W, "val")) != Some("0"))
                && donor.text(NUMBERING)? != parts.text(NUMBERING)?
            {
                return Err(Error::Invalid("numbering mismatch"));
            }
            Ok((STYLES, text.to_owned()))
        }
        Change::Bold { target, .. } | Change::FontSize { target, .. } => {
            let (name, val) = match change {
                Change::Bold { value, .. } => ("b", u16::from(value)),
                Change::FontSize {
                    half_points: points @ 1..=1638,
                    ..
                } => ("sz", points),
                _ => return Err(Error::Invalid("size")),
            };
            let part = if matches!(target, Target::Style(_)) {
                STYLES
            } else {
                DOCUMENT_PART
            };
            Ok((part, format_target(parts.text(part)?, target, name, val)?))
        }
        Change::ListStart {
            num_id,
            level,
            start,
        } => Ok((
            NUMBERING,
            list_start(parts.text(NUMBERING)?, num_id, level, start)?,
        )),
        Change::EqualColumns { section, .. } | Change::SectionBreak { section, .. } => Ok((
            DOCUMENT_PART,
            section_edit(parts.text(DOCUMENT_PART)?, section, change)?,
        )),
    }
}
