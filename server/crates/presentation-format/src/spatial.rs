//! D08. Office 2010 transition elements and Office 2013 named presets.
//! No free-form element names or renderer parameters come from XML.

use crate::ooxml::{P14_NS, P15_NS};
use crate::transition::{
    is_only_known_attrs, parse_bool, CardinalDirection, RevealDirection, SplitDirection,
    TransitionEffect, TransitionOrientation, TransitionVariantDescriptor,
};
use roxmltree::Node;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionCapability {
    Basic,
    Perspective3d,
    /// Perspective rendering plus independent background and object surfaces.
    DynamicContent,
    /// Opaque XML, including unknown compatibility choices.
    Unsupported,
}

/// Host declaration. Set perspective_3d only when the projection and depth
/// compositor (including any hardware it requires) is available.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransitionCapabilities {
    pub perspective_3d: bool,
    pub separate_background: bool,
}

impl TransitionCapabilities {
    pub const fn supports(self, capability: TransitionCapability) -> bool {
        match capability {
            TransitionCapability::Basic => true,
            TransitionCapability::Perspective3d => self.perspective_3d,
            TransitionCapability::DynamicContent => self.perspective_3d && self.separate_background,
            TransitionCapability::Unsupported => false,
        }
    }
}

/// The two independent flags of p14:prism, in (isContent, isInverted) order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrismKind {
    Cube,
    Box,
    Rotate,
    Orbit,
}

impl PrismKind {
    const fn flags(self) -> (bool, bool) {
        (
            matches!(self, Self::Rotate | Self::Orbit),
            matches!(self, Self::Box | Self::Orbit),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaperPreset {
    FallOver,
    Curtains,
    Fracture,
    Crush,
    PageCurlSingle,
    PageCurlDouble,
    Origami,
    Airplane,
    PeelOff,
    Drape,
    Wind,
    Prestige,
}

impl PaperPreset {
    const ALL: [Self; 12] = [
        Self::FallOver,
        Self::Curtains,
        Self::Fracture,
        Self::Crush,
        Self::PageCurlSingle,
        Self::PageCurlDouble,
        Self::Origami,
        Self::Airplane,
        Self::PeelOff,
        Self::Drape,
        Self::Wind,
        Self::Prestige,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FallOver => "fallOver",
            Self::Curtains => "curtains",
            Self::Fracture => "fracture",
            Self::Crush => "crush",
            Self::PageCurlSingle => "pageCurlSingle",
            Self::PageCurlDouble => "pageCurlDouble",
            Self::Origami => "origami",
            Self::Airplane => "airplane",
            Self::PeelOff => "peelOff",
            Self::Drape => "drape",
            Self::Wind => "wind",
            Self::Prestige => "prestige",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpatialTransition {
    Flip(RevealDirection),
    Switch(RevealDirection),
    Ferris(RevealDirection),
    Gallery(RevealDirection),
    Conveyor(RevealDirection),
    Pan(CardinalDirection),
    Doors(TransitionOrientation),
    Window(TransitionOrientation),
    Prism {
        kind: PrismKind,
        dir: CardinalDirection,
    },
    Flythrough {
        dir: SplitDirection,
        bounce: bool,
    },
    Preset {
        preset: PaperPreset,
        inv_x: bool,
        inv_y: bool,
    },
}

impl SpatialTransition {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Prism { kind, .. } => match kind {
                PrismKind::Cube => "cube",
                PrismKind::Box => "box",
                PrismKind::Rotate => "rotate",
                PrismKind::Orbit => "orbit",
            },
            Self::Preset { preset, .. } => preset.as_str(),
            Self::Flip(_) => "flip",
            Self::Switch(_) => "switch",
            Self::Ferris(_) => "ferris",
            Self::Gallery(_) => "gallery",
            Self::Conveyor(_) => "conveyor",
            Self::Pan(_) => "pan",
            Self::Doors(_) => "doors",
            Self::Window(_) => "window",
            Self::Flythrough { .. } => "flythrough",
        }
    }

    pub const fn fixed_background(self) -> bool {
        match self {
            Self::Prism { kind, .. } => kind.flags().0,
            Self::Pan(_)
            | Self::Ferris(_)
            | Self::Conveyor(_)
            | Self::Window(_)
            | Self::Flythrough { .. } => true,
            Self::Flip(_)
            | Self::Switch(_)
            | Self::Gallery(_)
            | Self::Doors(_)
            | Self::Preset { .. } => false,
        }
    }

    const fn element(self) -> &'static str {
        match self {
            Self::Flip(_) => "p14:flip",
            Self::Switch(_) => "p14:switch",
            Self::Ferris(_) => "p14:ferris",
            Self::Gallery(_) => "p14:gallery",
            Self::Conveyor(_) => "p14:conveyor",
            Self::Pan(_) => "p14:pan",
            Self::Doors(_) => "p14:doors",
            Self::Window(_) => "p14:window",
            Self::Prism { .. } => "p14:prism",
            Self::Flythrough { .. } => "p14:flythrough",
            Self::Preset { .. } => "p15:prstTrans",
        }
    }

    pub(crate) fn xml(self) -> String {
        let attrs = match self {
            Self::Flip(dir)
            | Self::Switch(dir)
            | Self::Ferris(dir)
            | Self::Gallery(dir)
            | Self::Conveyor(dir) => format!(r#"dir="{}""#, dir.as_str()),
            Self::Pan(dir) => format!(r#"dir="{}""#, dir.as_str()),
            Self::Doors(dir) | Self::Window(dir) => format!(r#"dir="{}""#, dir.as_str()),
            Self::Prism { kind, dir } => {
                let (content, inverted) = kind.flags();
                format!(
                    r#"dir="{}" isContent="{}" isInverted="{}""#,
                    dir.as_str(),
                    u8::from(content),
                    u8::from(inverted)
                )
            }
            Self::Flythrough { dir, bounce } => {
                format!(r#"dir="{}" hasBounce="{}""#, dir.as_str(), u8::from(bounce))
            }
            Self::Preset {
                preset,
                inv_x,
                inv_y,
            } => format!(
                r#"prst="{}" invX="{}" invY="{}""#,
                preset.as_str(),
                u8::from(inv_x),
                u8::from(inv_y)
            ),
        };
        format!("<{} {attrs}/>", self.element())
    }

    pub(crate) fn parse(node: Node<'_, '_>) -> Option<Self> {
        let tag = node.tag_name();
        let allowed: &[(&str, Option<&str>)] = match (tag.namespace()?, tag.name()) {
            (P15_NS, "prstTrans") => &[("prst", None), ("invX", None), ("invY", None)],
            (P14_NS, "prism") => &[("dir", None), ("isContent", None), ("isInverted", None)],
            (P14_NS, "flythrough") => &[("dir", None), ("hasBounce", None)],
            (P14_NS, _) => &[("dir", None)],
            _ => return None,
        };
        if !is_only_known_attrs(node, allowed) {
            return None;
        }
        let flag = |name: &str| parse_bool(node.attribute(name).unwrap_or("0"));
        let dir = node.attribute("dir");
        let lr = || RevealDirection::parse(dir.unwrap_or("l"));
        let side = || CardinalDirection::parse(dir.unwrap_or("l"));
        let orient = || TransitionOrientation::parse(dir.unwrap_or("horz"));
        Some(match tag.name() {
            "flip" => Self::Flip(lr()?),
            "switch" => Self::Switch(lr()?),
            "ferris" => Self::Ferris(lr()?),
            "conveyor" => Self::Conveyor(lr()?),
            "gallery" => Self::Gallery(lr()?),
            "pan" => Self::Pan(side()?),
            "doors" => Self::Doors(orient()?),
            "window" => Self::Window(orient()?),
            "prism" => Self::Prism {
                dir: side()?,
                kind: match (flag("isContent")?, flag("isInverted")?) {
                    (false, false) => PrismKind::Cube,
                    (false, true) => PrismKind::Box,
                    (true, false) => PrismKind::Rotate,
                    (true, true) => PrismKind::Orbit,
                },
            },
            "flythrough" => Self::Flythrough {
                dir: SplitDirection::parse(dir.unwrap_or("in"))?,
                bounce: flag("hasBounce")?,
            },
            "prstTrans" => {
                let name = node.attribute("prst")?;
                Self::Preset {
                    preset: PaperPreset::ALL.into_iter().find(|p| p.as_str() == name)?,
                    inv_x: flag("invX")?,
                    inv_y: flag("invY")?,
                }
            }
            _ => return None,
        })
    }
}

/// D08 inventory, separate from the D06 basic catalog. Each key is unique
/// within its family. Defaults describe omitted optional OOXML attributes.
pub fn spatial_transition_variant_catalog() -> Vec<TransitionVariantDescriptor> {
    use SpatialTransition::*;
    let mut entries = Vec::new();
    let mut add = |item: SpatialTransition, variant_key, is_default| {
        entries.push(TransitionVariantDescriptor {
            family: item.label(),
            ooxml_element: item.element(),
            namespace_uri: if matches!(item, Preset { .. }) {
                P15_NS
            } else {
                P14_NS
            },
            variant_key,
            is_default,
            thru_blk: false,
            effect: TransitionEffect::Spatial(item),
        });
    };
    for dir in RevealDirection::ALL {
        for item in [
            Flip(dir),
            Switch(dir),
            Ferris(dir),
            Gallery(dir),
            Conveyor(dir),
        ] {
            add(item, dir.as_str(), dir == RevealDirection::Left);
        }
    }
    for dir in CardinalDirection::ALL {
        let default = dir == CardinalDirection::Left;
        add(Pan(dir), dir.as_str(), default);
        for kind in [
            PrismKind::Cube,
            PrismKind::Box,
            PrismKind::Rotate,
            PrismKind::Orbit,
        ] {
            add(Prism { kind, dir }, dir.as_str(), default);
        }
    }
    for dir in TransitionOrientation::ALL {
        for item in [Doors(dir), Window(dir)] {
            add(item, dir.as_str(), dir == TransitionOrientation::Horizontal);
        }
    }
    for dir in SplitDirection::ALL {
        add(
            Flythrough { dir, bounce: false },
            dir.as_str(),
            dir == SplitDirection::In,
        );
        add(
            Flythrough { dir, bounce: true },
            if dir == SplitDirection::In {
                "in-bounce"
            } else {
                "out-bounce"
            },
            false,
        );
    }
    for preset in PaperPreset::ALL {
        for (inv_x, inv_y, key) in [
            (false, false, "default"),
            (true, false, "invX"),
            (false, true, "invY"),
            (true, true, "invXY"),
        ] {
            add(
                Preset {
                    preset,
                    inv_x,
                    inv_y,
                },
                key,
                !inv_x && !inv_y,
            );
        }
    }
    entries
}
