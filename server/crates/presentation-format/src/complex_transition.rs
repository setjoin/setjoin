//! D09 transition vocabulary and inventory. Unrecognized markup stays owned
//! by the D05 verbatim transition, including every compatibility branch.

use roxmltree::Node;

use crate::model::{ro, ReadOnlyCode, ReadOnlyReason};
use crate::ooxml::{P14_NS, P15_NS, PM_NS};
use crate::transition::is_only_known_attrs;
use crate::{
    CardinalDirection, OrdinalDirection, PresentationSnapshot, SlideId, SlideTransition,
    SlideshowDeck, SplitDirection, TransitionEffect, TransitionVariantDescriptor,
};

pub(crate) const MAX_TRANSITION_BYTES: usize = 128 * 1024;
pub(crate) const MAX_ATTRIBUTE_BYTES: usize = 4096;

// Check the whole block before copying opaque XML, collecting namespace
// hints or walking multiple Choice branches. Over-limit packages retain
// their original bytes through the normal read-only path.
pub(crate) fn check_transition_bounds(
    node: Node<'_, '_>,
    part: &str,
) -> Result<(), ReadOnlyReason> {
    let oversized = node.range().len() > MAX_TRANSITION_BYTES
        || node
            .descendants()
            .filter(Node::is_element)
            .enumerate()
            .any(|(i, el)| {
                i >= 256
                    || el.attributes().len() > 32
                    || el.attributes().any(|a| {
                        a.name().len() > MAX_ATTRIBUTE_BYTES
                            || a.value().len() > MAX_ATTRIBUTE_BYTES
                    })
                    || el
                        .namespaces()
                        .enumerate()
                        .any(|(j, ns)| j >= 64 || ns.uri().len() > MAX_ATTRIBUTE_BYTES)
            });
    if oversized {
        return Err(ro(
            ReadOnlyCode::LimitExceeded,
            format!("{part}: transition XML exceeds size or attribute limits"),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RippleOrigin {
    Center,
    Corner(OrdinalDirection),
}

impl RippleOrigin {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Center => "center",
            Self::Corner(dir) => dir.as_str(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShredPattern {
    Strip,
    Rectangle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GlitterPattern {
    Diamond,
    Hexagon,
}

/// Directions follow the same motion convention as Push and Wipe. Ripple
/// uses a source point instead. The Office 2013 effects are preset names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ComplexTransition {
    Ripple {
        origin: RippleOrigin,
    },
    Vortex {
        dir: CardinalDirection,
    },
    Shred {
        pattern: ShredPattern,
        dir: SplitDirection,
    },
    Glitter {
        pattern: GlitterPattern,
        dir: CardinalDirection,
    },
    Honeycomb,
    Fracture,
    Crush,
    FallOver,
    Curtains,
    Wind,
    Flash,
    Warp {
        dir: SplitDirection,
    },
    Newsflash,
    Random,
}

impl ComplexTransition {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ripple { .. } => "ripple",
            Self::Vortex { .. } => "vortex",
            Self::Shred { .. } => "shred",
            Self::Glitter { .. } => "glitter",
            Self::Honeycomb => "honeycomb",
            Self::Fracture => "fracture",
            Self::Crush => "crush",
            Self::FallOver => "fallOver",
            Self::Curtains => "curtains",
            Self::Wind => "wind",
            Self::Flash => "flash",
            Self::Warp { .. } => "warp",
            Self::Newsflash => "newsflash",
            Self::Random => "random",
        }
    }

    pub(crate) const fn extension(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Newsflash | Self::Random => None,
            Self::Fracture | Self::Crush | Self::FallOver | Self::Curtains | Self::Wind => {
                Some(("p15", P15_NS))
            }
            _ => Some(("p14", P14_NS)),
        }
    }

    const fn tag(self) -> &'static str {
        match self {
            Self::Ripple { .. } => "p14:ripple",
            Self::Vortex { .. } => "p14:vortex",
            Self::Shred { .. } => "p14:shred",
            Self::Glitter { .. } => "p14:glitter",
            Self::Honeycomb => "p14:honeycomb",
            Self::Flash => "p14:flash",
            Self::Warp { .. } => "p14:warp",
            Self::Newsflash => "p:newsflash",
            Self::Random => "p:random",
            Self::Fracture | Self::Crush | Self::FallOver | Self::Curtains | Self::Wind => {
                "p15:prstTrans"
            }
        }
    }

    pub(crate) fn xml(self) -> String {
        let tag = self.tag();
        let attrs = match self {
            Self::Ripple { origin } => format!(" dir=\"{}\"", origin.as_str()),
            Self::Vortex { dir } => format!(" dir=\"{}\"", dir.as_str()),
            Self::Warp { dir } => format!(" dir=\"{}\"", dir.as_str()),
            Self::Shred { pattern, dir } => {
                let name = match pattern {
                    ShredPattern::Strip => "strip",
                    ShredPattern::Rectangle => "rectangle",
                };
                format!(" pattern=\"{name}\" dir=\"{}\"", dir.as_str())
            }
            Self::Glitter { pattern, dir } => {
                let name = match pattern {
                    GlitterPattern::Diamond => "diamond",
                    GlitterPattern::Hexagon => "hexagon",
                };
                format!(" pattern=\"{name}\" dir=\"{}\"", dir.as_str())
            }
            Self::Honeycomb | Self::Newsflash | Self::Random | Self::Flash => String::new(),
            Self::Fracture | Self::Crush | Self::FallOver | Self::Curtains | Self::Wind => {
                format!(" prst=\"{}\"", self.label())
            }
        };
        format!("<{tag}{attrs}/>")
    }

    // Called only for leaf elements. Never coerce an explicit unrecognized
    // value to the default or infer an effect from its local name alone.
    pub(crate) fn parse(node: Node<'_, '_>) -> Option<Self> {
        let dir = node.attribute("dir");
        let pattern = node.attribute("pattern");
        let dir_only = || is_only_known_attrs(node, &[("dir", None)]);
        let patterned = || is_only_known_attrs(node, &[("dir", None), ("pattern", None)]);
        let bare = || node.attributes().len() == 0;
        match (node.tag_name().namespace()?, node.tag_name().name()) {
            (P14_NS, "ripple") if dir_only() => Some(Self::Ripple {
                origin: match dir {
                    None | Some("center") => RippleOrigin::Center,
                    Some(value) => RippleOrigin::Corner(OrdinalDirection::parse(value)?),
                },
            }),
            (P14_NS, "vortex") if dir_only() => Some(Self::Vortex {
                dir: CardinalDirection::parse(dir.unwrap_or("l"))?,
            }),
            (P14_NS, "shred") if patterned() => Some(Self::Shred {
                pattern: match pattern.unwrap_or("strip") {
                    "strip" => ShredPattern::Strip,
                    "rectangle" => ShredPattern::Rectangle,
                    _ => return None,
                },
                dir: SplitDirection::parse(dir.unwrap_or("in"))?,
            }),
            (P14_NS, "glitter") if patterned() => Some(Self::Glitter {
                pattern: match pattern.unwrap_or("diamond") {
                    "diamond" => GlitterPattern::Diamond,
                    "hexagon" => GlitterPattern::Hexagon,
                    _ => return None,
                },
                dir: CardinalDirection::parse(dir.unwrap_or("l"))?,
            }),
            (P14_NS, "honeycomb") if bare() => Some(Self::Honeycomb),
            (P14_NS, "flash") if bare() => Some(Self::Flash),
            (P14_NS, "warp") if dir_only() => Some(Self::Warp {
                dir: SplitDirection::parse(dir.unwrap_or("out"))?,
            }),
            (PM_NS, "newsflash") if bare() => Some(Self::Newsflash),
            (PM_NS, "random") if bare() => Some(Self::Random),
            (P15_NS, "prstTrans") if is_only_known_attrs(node, &[("prst", None)]) => {
                match node.attribute("prst")? {
                    "fracture" => Some(Self::Fracture),
                    "crush" => Some(Self::Crush),
                    "fallOver" => Some(Self::FallOver),
                    "curtains" => Some(Self::Curtains),
                    "wind" => Some(Self::Wind),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

/// All editable complex variants, in stable menu order.
pub fn complex_transition_variant_catalog() -> Vec<TransitionVariantDescriptor> {
    use ComplexTransition::*;
    let mut catalog = Vec::new();
    let mut add = |effect: ComplexTransition, variant_key, is_default| {
        catalog.push(TransitionVariantDescriptor {
            family: effect.label(),
            ooxml_element: effect.tag(),
            namespace_uri: effect.extension().map_or(PM_NS, |(_, uri)| uri),
            variant_key,
            is_default,
            thru_blk: false,
            effect: TransitionEffect::Complex(effect),
        });
    };

    add(
        Ripple {
            origin: RippleOrigin::Center,
        },
        "center",
        true,
    );
    for corner in OrdinalDirection::ALL {
        add(
            Ripple {
                origin: RippleOrigin::Corner(corner),
            },
            corner.as_str(),
            false,
        );
    }
    for dir in CardinalDirection::ALL {
        add(Vortex { dir }, dir.as_str(), dir == CardinalDirection::Left);
    }
    for dir in SplitDirection::ALL {
        let outward = dir == SplitDirection::Out;
        add(
            Shred {
                pattern: ShredPattern::Strip,
                dir,
            },
            if outward { "strip-out" } else { "strip-in" },
            dir == SplitDirection::In,
        );
        add(
            Shred {
                pattern: ShredPattern::Rectangle,
                dir,
            },
            if outward {
                "rectangle-out"
            } else {
                "rectangle-in"
            },
            false,
        );
    }
    for (dir, diamond, hexagon) in [
        (CardinalDirection::Left, "diamond-l", "hexagon-l"),
        (CardinalDirection::Right, "diamond-r", "hexagon-r"),
        (CardinalDirection::Up, "diamond-u", "hexagon-u"),
        (CardinalDirection::Down, "diamond-d", "hexagon-d"),
    ] {
        add(
            Glitter {
                pattern: GlitterPattern::Diamond,
                dir,
            },
            diamond,
            dir == CardinalDirection::Left,
        );
        add(
            Glitter {
                pattern: GlitterPattern::Hexagon,
                dir,
            },
            hexagon,
            false,
        );
    }
    for effect in [
        Honeycomb, Fracture, Crush, FallOver, Curtains, Wind, Flash, Newsflash, Random,
    ] {
        add(effect, "default", true);
    }
    for dir in SplitDirection::ALL {
        add(Warp { dir }, dir.as_str(), dir == SplitDirection::Out);
    }
    catalog
}

/// One gap per opaque transition (the complete block, including all choices).
/// Borrows the current revision so edits cannot leave a stale pass decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownTransitionRecord<'a> {
    pub slide_index: usize,
    pub slide_id: SlideId,
    pub raw_xml: &'a str,
    pub namespace_hints: &'a [String],
}

/// An empty registry only indicates that all encountered variants were
/// recognized. It cannot establish native playback or menu completeness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionInventory<'a> {
    gaps: Vec<UnknownTransitionRecord<'a>>,
}

impl<'a> TransitionInventory<'a> {
    fn collect(slides: impl Iterator<Item = (SlideId, Option<&'a SlideTransition>)>) -> Self {
        let gaps = slides
            .enumerate()
            .filter_map(|(slide_index, (slide_id, transition))| {
                let TransitionEffect::Unknown {
                    raw_xml,
                    namespace_hints,
                } = &transition?.effect
                else {
                    return None;
                };
                Some(UnknownTransitionRecord {
                    slide_index,
                    slide_id,
                    raw_xml,
                    namespace_hints,
                })
            })
            .collect();
        Self { gaps }
    }

    pub fn gaps(&self) -> &[UnknownTransitionRecord<'a>] {
        &self.gaps
    }

    pub fn blocks_group_pass(&self) -> bool {
        !self.gaps.is_empty()
    }
}

impl PresentationSnapshot {
    /// Includes hidden slides, duplicates and effects outside this library's profile.
    pub fn transition_inventory(&self) -> TransitionInventory<'_> {
        TransitionInventory::collect(self.slides.iter().map(|s| (s.id, s.transition.as_ref())))
    }
}

impl SlideshowDeck {
    pub fn transition_inventory(&self) -> TransitionInventory<'_> {
        TransitionInventory::collect(self.slides().iter().map(|s| (s.id, s.transition.as_ref())))
    }
}
