use roxmltree::Node;

use super::parse::{one, required};
use super::*;

pub(super) const WP: &str =
    "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing";
const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wrap {
    Square,
    Tight,
    TopAndBottom,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapSide {
    Both,
    Largest,
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PositionBase {
    Page,
    Margin,
    Column,
    Paragraph,
    Line,
}

#[derive(Debug)]
pub struct Anchor {
    pub horizontal: PositionBase,
    pub vertical: PositionBase,
    pub x_emu: i32,
    pub y_emu: i32,
    pub wrap: Wrap,
    pub side: WrapSide,
    pub behind_doc: bool,
    pub relative_height: u32,
    /// Left, top, right, bottom clearance.
    pub distances_emu: [u32; 4],
    /// Tight wrap outline in the DrawingML 21600-unit coordinate space.
    pub polygon: Vec<(i32, i32)>,
    pub(super) offsets: [Range<usize>; 2],
    pub(super) wrap_tag: Range<usize>,
    pub(super) behind_attr: Option<Range<usize>>,
    pub(super) start: usize,
}

#[derive(Debug)]
pub struct Image {
    pub id: u32,
    pub name: String,
    pub descr: Option<String>,
    pub title: Option<String>,
    pub relationship: String,
    pub width_emu: u32,
    pub height_emu: u32,
    /// UTF-8 offset within the concatenated text runs.
    pub offset: usize,
    /// Absent for inline objects.
    pub anchor: Option<Anchor>,
    pub(super) range: Range<usize>,
    pub(super) description: Option<Range<usize>>,
    pub(super) title_attr: Option<Range<usize>>,
    pub(super) attr_start: usize,
}

fn attr<'a>(n: Node<'a, '_>, key: &str) -> Result<&'a str> {
    n.attribute(key)
        .filter(|s| !s.is_empty() && s.len() <= 4096)
        .ok_or(Invalid("missing or invalid picture property"))
}

fn unsigned(n: Node<'_, '_>, key: &str) -> Result<u32> {
    attr(n, key)?.parse().map_err(|_| Invalid("picture number"))
}

fn position(n: Node<'_, '_>, name: &str) -> Result<(PositionBase, i32, Range<usize>)> {
    let pos = required(n, WP, name)?;
    let base = match (attr(pos, "relativeFrom")?, name) {
        ("page", _) => PositionBase::Page,
        ("margin", _) => PositionBase::Margin,
        ("column", "positionH") => PositionBase::Column,
        ("paragraph", "positionV") => PositionBase::Paragraph,
        ("line", "positionV") => PositionBase::Line,
        _ => return Err(Invalid("position base")),
    };
    let offset = required(pos, WP, "posOffset")?;
    if offset.children().count() != 1 || !offset.first_child().is_some_and(|c| c.is_text()) {
        return Err(Invalid("invalid anchor offset"));
    }
    let value = offset
        .text()
        .and_then(|s| s.trim().parse().ok())
        .ok_or(Invalid("anchor offset"))?;
    if pos.children().filter(Node::is_element).count() != 1 {
        return Err(Invalid("ambiguous position"));
    }
    Ok((base, value, offset.range()))
}

fn outline(wrap: Node<'_, '_>) -> Result<Vec<(i32, i32)>> {
    let mut points = Vec::new();
    if let Some(poly) = one(wrap, WP, "wrapPolygon")? {
        for p in poly.children().filter(Node::is_element) {
            if points.len() >= 128 {
                return Err(Limit("wrap polygon"));
            }
            let tag = if points.is_empty() { "start" } else { "lineTo" };
            if !p.has_tag_name((WP, tag)) {
                return Err(Invalid("wrap polygon point"));
            }
            let coord = |axis| {
                attr(p, axis)?
                    .parse::<i32>()
                    .ok()
                    .filter(|x| (-21600..=43200).contains(x))
                    .ok_or(Invalid("polygon coordinate"))
            };
            points.push((coord("x")?, coord("y")?));
        }
        if points.len() < 3 {
            return Err(Invalid("incomplete polygon"));
        }
    }
    Ok(points)
}

fn anchor(n: Node<'_, '_>) -> Result<Anchor> {
    let (horizontal, x_emu, x) = position(n, "positionH")?;
    let (vertical, y_emu, y) = position(n, "positionV")?;
    if !matches!(n.attribute("simplePos"), None | Some("false" | "0")) {
        return Err(Invalid("simplePos anchor"));
    }
    let behind_doc = match n.attribute("behindDoc") {
        None | Some("0" | "false") => false,
        Some("1" | "true") => true,
        _ => return Err(Invalid("invalid behindDoc")),
    };
    let mut wraps = n.children().filter(|c| {
        c.tag_name().namespace() == Some(WP) && c.tag_name().name().starts_with("wrap")
    });
    let tag = wraps.next().ok_or(Invalid("missing wrap"))?;
    if wraps.next().is_some() {
        return Err(Invalid("multiple wraps"));
    }
    let wrap = match tag.tag_name().name() {
        "wrapSquare" => Wrap::Square,
        "wrapTight" => Wrap::Tight,
        "wrapTopAndBottom" => Wrap::TopAndBottom,
        "wrapNone" => Wrap::None,
        _ => return Err(Invalid("unsupported wrap")),
    };
    let side = match tag.attribute("wrapText") {
        None | Some("bothSides") => WrapSide::Both,
        Some("largest") => WrapSide::Largest,
        Some("left") => WrapSide::Left,
        Some("right") => WrapSide::Right,
        _ => return Err(Invalid("invalid wrapText")),
    };
    let mut distances_emu = [0; 4];
    for (d, name) in distances_emu
        .iter_mut()
        .zip(["distL", "distT", "distR", "distB"])
    {
        if let Some(value) = tag.attribute(name).or_else(|| n.attribute(name)) {
            *d = value.parse().map_err(|_| Invalid("wrap distance"))?;
        }
    }
    let relative_height = n
        .attribute("relativeHeight")
        .map(|_| unsigned(n, "relativeHeight"))
        .transpose()?
        .unwrap_or(0);
    Ok(Anchor {
        horizontal,
        vertical,
        x_emu,
        y_emu,
        wrap,
        side,
        behind_doc,
        relative_height,
        distances_emu,
        polygon: outline(tag)?,
        offsets: [x, y],
        wrap_tag: tag.range(),
        behind_attr: n.attribute_node("behindDoc").map(|a| a.range_value()),
        start: n.range().start,
    })
}

pub(super) fn parse(drawing: Node<'_, '_>, offset: usize) -> Result<Image> {
    let mut objects = drawing.children().filter(Node::is_element);
    let n = objects.next().ok_or(Invalid("empty drawing"))?;
    if objects.next().is_some() {
        return Err(Invalid("multiple drawing objects"));
    }
    let anchor = if n.has_tag_name((WP, "anchor")) {
        Some(anchor(n)?)
    } else if n.has_tag_name((WP, "inline")) {
        None
    } else {
        return Err(Invalid("unsupported drawing"));
    };
    let extent = required(n, WP, "extent")?;
    let width_emu = unsigned(extent, "cx")?;
    let height_emu = unsigned(extent, "cy")?;
    if width_emu == 0 || height_emu == 0 {
        return Err(Invalid("empty extent"));
    }
    let props = required(n, WP, "docPr")?;
    let id = unsigned(props, "id")?;
    let name = attr(props, "name")?.to_owned();
    const PIC: &str = "http://schemas.openxmlformats.org/drawingml/2006/picture";
    let data = required(required(n, A, "graphic")?, A, "graphicData")?;
    let picture = required(data, PIC, "pic")?;
    let blip = required(required(picture, PIC, "blipFill")?, A, "blip")?;
    if data.attribute("uri") != Some(PIC) || blip.has_attribute((R, "link")) {
        return Err(Invalid("linked or ambiguous image"));
    }
    let relationship = blip
        .attribute((R, "embed"))
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or(Invalid("missing embed"))?
        .to_owned();
    let range = |name: &str| props.attribute_node(name).map(|a| a.range_value());
    Ok(Image {
        id,
        name,
        descr: props.attribute("descr").map(str::to_owned),
        title: props.attribute("title").map(str::to_owned),
        relationship,
        width_emu,
        height_emu,
        offset,
        anchor,
        range: drawing.range(),
        description: range("descr"),
        title_attr: range("title"),
        attr_start: props
            .attribute_node("id")
            .ok_or(Invalid("id"))?
            .range()
            .start,
    })
}
