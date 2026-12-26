//! D09 transition vocabulary and inventory. Unrecognized markup stays owned
//! by the D05 verbatim transition, including every compatibility branch.

use roxmltree::Node;

use crate::model::{ro, ReadOnlyCode, ReadOnlyReason};
use crate::ooxml::{P14_NS, PM_NS};
use crate::{
    CardinalDirection, GlitterPattern, OrdinalDirection, PresentationSnapshot, ShredPattern,
    SlideId, SlideTransition, SlideshowDeck, SplitDirection, TextureEffect, TransitionEffect,
    TransitionVariantDescriptor,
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
                        // Long wheel tokens are opaque under the D07 32-byte
                        // token gate. They remain subject to the block limit.
                        let spokes = a.name() == "spokes"
                            && a.namespace().is_none()
                            && (el.has_tag_name((PM_NS, "wheel"))
                                || el.has_tag_name((P14_NS, "wheelReverse")));
                        a.name().len() > MAX_ATTRIBUTE_BYTES
                            || (!spokes && a.value().len() > MAX_ATTRIBUTE_BYTES)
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

    // OOXML carries the effect parameters, not a choice of compositor.
    pub(crate) const fn into_effect(self) -> TransitionEffect {
        let texture = match self {
            Self::Ripple { origin } => TextureEffect::Ripple {
                origin: match origin {
                    RippleOrigin::Center => None,
                    RippleOrigin::Corner(dir) => Some(dir),
                },
            },
            Self::Vortex { dir } => TextureEffect::Vortex { dir },
            Self::Shred { pattern, dir } => TextureEffect::Shred { pattern, dir },
            Self::Glitter { pattern, dir } => TextureEffect::Glitter { pattern, dir },
            Self::Honeycomb => TextureEffect::Honeycomb,
            Self::Fracture => TextureEffect::Fracture,
            Self::Crush => TextureEffect::Crush,
            Self::Curtains => TextureEffect::Curtains,
            Self::Newsflash => return TransitionEffect::Newsflash,
            Self::FallOver | Self::Wind | Self::Flash | Self::Warp { .. } | Self::Random => {
                return TransitionEffect::Complex(self);
            }
        };
        TransitionEffect::Texture(texture)
    }

    pub(crate) fn append_xml(self, children: &mut String) {
        if let TransitionEffect::Texture(texture) = self.into_effect() {
            texture.append_xml(children);
            return;
        }
        let tag = self.tag();
        let attrs = match self {
            Self::Warp { dir } => format!(" dir=\"{}\"", dir.as_str()),
            Self::FallOver | Self::Wind => format!(" prst=\"{}\"", self.label()),
            _ => String::new(),
        };
        children.push_str(&format!("<{tag}{attrs}/>"));
    }
}

impl From<TextureEffect> for ComplexTransition {
    fn from(texture: TextureEffect) -> Self {
        match texture {
            TextureEffect::Ripple { origin } => Self::Ripple {
                origin: origin.map_or(RippleOrigin::Center, RippleOrigin::Corner),
            },
            TextureEffect::Vortex { dir } => Self::Vortex { dir },
            TextureEffect::Shred { pattern, dir } => Self::Shred { pattern, dir },
            TextureEffect::Glitter { pattern, dir } => Self::Glitter { pattern, dir },
            TextureEffect::Honeycomb => Self::Honeycomb,
            TextureEffect::Fracture => Self::Fracture,
            TextureEffect::Crush => Self::Crush,
            TextureEffect::Curtains => Self::Curtains,
        }
    }
}

impl TransitionEffect {
    /// Recover the complex parameters from either catalog or a reopened slide.
    pub fn as_complex(&self) -> Option<ComplexTransition> {
        match self {
            Self::Complex(effect) => Some(*effect),
            Self::Texture(texture) => Some((*texture).into()),
            Self::Newsflash => Some(ComplexTransition::Newsflash),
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
            namespace_uri: TransitionEffect::Complex(effect)
                .extension_ns()
                .map_or(PM_NS, |(_, uri)| uri),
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
