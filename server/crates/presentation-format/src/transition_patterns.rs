//! D07 pattern inventory and Office extension parameters.
use crate::ooxml::PM_NS;
use crate::{
    basic_transition_variant_catalog, CardinalDirection, OrdinalDirection, SplitDirection,
    TransitionEffect, TransitionVariantDescriptor, DEFAULT_WHEEL_SPOKES,
};
use roxmltree::Node;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShredPattern {
    Strip,
    Rectangle,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GlitterPattern {
    Hexagon,
    Diamond,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextureEffect {
    Shred {
        pattern: ShredPattern,
        dir: SplitDirection,
    },
    Honeycomb,
    Glitter {
        pattern: GlitterPattern,
        dir: CardinalDirection,
    },
    /// None starts at the center.
    Ripple {
        origin: Option<OrdinalDirection>,
    },
    Vortex {
        dir: CardinalDirection,
    },
    Fracture,
    Crush,
    Curtains,
}

impl TextureEffect {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Shred { .. } => "shred",
            Self::Honeycomb => "honeycomb",
            Self::Glitter { .. } => "glitter",
            Self::Ripple { .. } => "ripple",
            Self::Vortex { .. } => "vortex",
            Self::Fracture => "fracture",
            Self::Crush => "crush",
            Self::Curtains => "curtains",
        }
    }

    pub(crate) const fn is_preset(self) -> bool {
        matches!(self, Self::Fracture | Self::Crush | Self::Curtains)
    }

    pub(crate) fn append_xml(self, xml: &mut String) {
        if self.is_preset() {
            xml.push_str(&format!("<p15:prstTrans prst=\"{}\"/>", self.label()));
            return;
        }
        xml.push_str("<p14:");
        xml.push_str(self.label());
        let mut attr = |name: &str, value: &str| xml.push_str(&format!(" {name}=\"{value}\""));
        match self {
            Self::Shred { pattern, dir } => {
                attr(
                    "pattern",
                    match pattern {
                        ShredPattern::Strip => "strip",
                        ShredPattern::Rectangle => "rectangle",
                    },
                );
                attr("dir", dir.as_str());
            }
            Self::Glitter { pattern, dir } => {
                attr(
                    "pattern",
                    match pattern {
                        GlitterPattern::Hexagon => "hexagon",
                        GlitterPattern::Diamond => "diamond",
                    },
                );
                attr("dir", dir.as_str());
            }
            Self::Ripple { origin } => {
                attr("dir", origin.map_or("center", OrdinalDirection::as_str))
            }
            Self::Vortex { dir } => attr("dir", dir.as_str()),
            Self::Honeycomb | Self::Fracture | Self::Crush | Self::Curtains => {}
        }
        xml.push_str("/>");
    }

    pub(crate) fn parse_p14(node: Node<'_, '_>) -> Option<Self> {
        let name = node.tag_name().name();
        for attr in node.attributes() {
            if attr.namespace().is_some()
                || !matches!(
                    (name, attr.name()),
                    ("shred" | "glitter", "pattern" | "dir") | ("ripple" | "vortex", "dir")
                )
            {
                return None;
            }
        }
        let dir = node.attribute("dir");
        let pattern = node.attribute("pattern");
        Some(match name {
            "shred" => Self::Shred {
                pattern: match pattern.unwrap_or("strip") {
                    "strip" => ShredPattern::Strip,
                    "rectangle" => ShredPattern::Rectangle,
                    _ => return None,
                },
                dir: SplitDirection::parse(dir.unwrap_or("in"))?,
            },
            "glitter" => Self::Glitter {
                pattern: match pattern.unwrap_or("diamond") {
                    "hexagon" => GlitterPattern::Hexagon,
                    "diamond" => GlitterPattern::Diamond,
                    _ => return None,
                },
                dir: CardinalDirection::parse(dir.unwrap_or("l"))?,
            },
            "ripple" => Self::Ripple {
                origin: match dir {
                    None | Some("center") => None,
                    Some(raw) => Some(OrdinalDirection::parse(raw)?),
                },
            },
            "vortex" => Self::Vortex {
                dir: CardinalDirection::parse(dir.unwrap_or("l"))?,
            },
            "honeycomb" => Self::Honeycomb,
            _ => return None,
        })
    }
}

/// All mask variants, including the patterned subset of the D06 catalog.
pub fn pattern_transition_variant_catalog() -> Vec<TransitionVariantDescriptor> {
    use TextureEffect::*;
    use TransitionEffect::*;
    let mut entries = basic_transition_variant_catalog();
    entries.retain(|v| {
        matches!(
            v.effect,
            Blinds { .. }
                | Checker { .. }
                | Comb { .. }
                | Strips { .. }
                | RandomBar { .. }
                | Dissolve
        )
    });
    let mut add = |effect: TransitionEffect, ooxml_element, variant_key, is_default| {
        entries.push(TransitionVariantDescriptor {
            family: effect.label(),
            ooxml_element,
            namespace_uri: effect.extension_ns().map_or(PM_NS, |(_, uri)| uri),
            variant_key,
            is_default,
            thru_blk: false,
            effect,
        });
    };
    for (effect, tag) in [
        (Circle, "p:circle"),
        (Diamond, "p:diamond"),
        (Plus, "p:plus"),
        (Wedge, "p:wedge"),
        (Newsflash, "p:newsflash"),
        (Texture(Honeycomb), "p14:honeycomb"),
        (Texture(Fracture), "p15:prstTrans"),
        (Texture(Crush), "p15:prstTrans"),
        (Texture(Curtains), "p15:prstTrans"),
    ] {
        add(effect, tag, "default", true);
    }
    for (spokes, key) in (1..=8).zip(["1", "2", "3", "4", "5", "6", "7", "8"]) {
        let default = spokes == DEFAULT_WHEEL_SPOKES;
        add(Wheel { spokes }, "p:wheel", key, default);
        add(WheelReverse { spokes }, "p14:wheelReverse", key, default);
    }
    add(
        Texture(Ripple {
            origin: Option::None,
        }),
        "p14:ripple",
        "center",
        true,
    );
    for dir in OrdinalDirection::ALL {
        add(
            Texture(Ripple { origin: Some(dir) }),
            "p14:ripple",
            dir.as_str(),
            false,
        );
    }
    for dir in CardinalDirection::ALL {
        add(
            Texture(Vortex { dir }),
            "p14:vortex",
            dir.as_str(),
            dir == CardinalDirection::Left,
        );
        let (hex, diamond) = match dir {
            CardinalDirection::Left => ("hexagon-l", "diamond-l"),
            CardinalDirection::Right => ("hexagon-r", "diamond-r"),
            CardinalDirection::Up => ("hexagon-u", "diamond-u"),
            CardinalDirection::Down => ("hexagon-d", "diamond-d"),
        };
        add(
            Texture(Glitter {
                pattern: GlitterPattern::Hexagon,
                dir,
            }),
            "p14:glitter",
            hex,
            false,
        );
        add(
            Texture(Glitter {
                pattern: GlitterPattern::Diamond,
                dir,
            }),
            "p14:glitter",
            diamond,
            dir == CardinalDirection::Left,
        );
    }
    for dir in SplitDirection::ALL {
        let (strip, rectangle) = match dir {
            SplitDirection::In => ("strip-in", "rectangle-in"),
            SplitDirection::Out => ("strip-out", "rectangle-out"),
        };
        add(
            Texture(Shred {
                pattern: ShredPattern::Strip,
                dir,
            }),
            "p14:shred",
            strip,
            dir == SplitDirection::In,
        );
        add(
            Texture(Shred {
                pattern: ShredPattern::Rectangle,
                dir,
            }),
            "p14:shred",
            rectangle,
            false,
        );
    }
    entries
}
