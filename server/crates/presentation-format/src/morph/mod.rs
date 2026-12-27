//! Deterministic Morph previews for adjacent slides (#1145).
//!
//! Project D03 registries with [`MorphSlide::from_registry`], adjust names or
//! opacity for a preview, then build a [`MorphPlan`] once and sample it with
//! [`MorphPlan::snapshot`]. Group children use absolute EMUs. Group tracks
//! describe containers and must not transform or fade their children again.
//!
//! For the editable text-shape PPTX slice, persist [`MorphMode::transition`]
//! through the existing document transition API and rebuild with
//! [`MorphPlan::from_pptx`]. D05 retains the original markup as an unknown
//! effect. This module doesn't change slideshow playback or package admission.
#![forbid(unsafe_code)]

mod matching;
mod package;
mod text;

use std::collections::BTreeMap;
use std::fmt;

use crate::{Bounds, ObjectError, ObjectId, ObjectRegistry, ReadOnlyReason, SlideId, SlideObject};

pub use matching::{FadeReason, MatchReason, MorphMatch, MorphPlan};
pub use text::{RunFrame, RunMatch};

/// Per slide, including containers, unpaired objects and their text.
pub const MAX_OBJECTS: usize = 4096;
/// Per object, measured in UTF-8 bytes.
pub const MAX_NAME_BYTES: usize = 512;
/// Aggregate Unicode scalar count per slide, including whitespace.
pub const MAX_CHARACTERS: usize = 65_536;
/// Aggregate run count per slide, checked before building any tracks.
pub const MAX_TOKENS: usize = 16_384;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MorphMode {
    /// Interpolate the object as a unit, without text tracks.
    Objects,
    /// Pair exact, whitespace-delimited words within each matched object.
    Words,
    /// Pair Unicode scalar values, including whitespace, without normalization.
    Characters,
}

#[derive(Debug, PartialEq, Eq)]
pub enum MorphError {
    TooManyObjects,
    NameTooLong(ObjectId),
    TooManyCharacters,
    TooManyTokens,
    InvalidObject(ObjectId),
    InvalidRegistry(ObjectError),
    InvalidPackage(ReadOnlyReason),
    NoAdjacentPair(SlideId),
    UnsupportedTransition,
}

impl fmt::Display for MorphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyObjects => write!(f, "Morph exceeds {MAX_OBJECTS} objects per slide"),
            Self::NameTooLong(id) => write!(f, "object {id} name exceeds {MAX_NAME_BYTES} bytes"),
            Self::TooManyCharacters => {
                write!(f, "Morph exceeds {MAX_CHARACTERS} characters per slide")
            }
            Self::TooManyTokens => write!(f, "Morph exceeds {MAX_TOKENS} tokens per slide"),
            Self::InvalidObject(id) => write!(f, "invalid Morph object {id}"),
            Self::InvalidRegistry(error) => error.fmt(f),
            Self::InvalidPackage(error) => error.fmt(f),
            Self::NoAdjacentPair(id) => write!(f, "no adjacent pair ending at slide {id}"),
            Self::UnsupportedTransition => f.write_str("no supported Morph transition"),
        }
    }
}

impl std::error::Error for MorphError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObjectKind {
    Shape,
    Group,
    Table,
    Chart,
    Formula,
    Connector,
    UnsupportedEmbedded,
}

/// Editable preview input. Order in the slide vector is back to front.
#[derive(Debug, Clone, PartialEq)]
pub struct MorphObject {
    pub id: ObjectId,
    pub name: String,
    pub kind: ObjectKind,
    pub parent: Option<ObjectId>,
    pub bounds: Option<Bounds>,
    pub rotation_deg: f64,
    pub opacity: f64,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MorphSlide {
    pub id: SlideId,
    pub objects: Vec<MorphObject>,
}

impl MorphSlide {
    /// Keep every object exactly once, even across group boundaries. D03
    /// doesn't store object opacity, so the initial projection is opaque.
    pub fn from_registry(registry: &ObjectRegistry) -> Result<Self, MorphError> {
        check_count(registry.len())?;
        let order = registry
            .z_order_sequence()
            .map_err(MorphError::InvalidRegistry)?;
        let mut parents = BTreeMap::new();
        let mut objects = Vec::with_capacity(order.len());
        let mut remaining = MAX_CHARACTERS;
        for id in order {
            let object = registry.get(id).ok_or(MorphError::InvalidObject(id))?;
            let (kind, rotation, text) = match object {
                SlideObject::Shape(s) => (ObjectKind::Shape, s.rotation_deg, s.text.as_str()),
                SlideObject::Group(g) => {
                    for child in &g.children {
                        parents.insert(*child, id);
                    }
                    (ObjectKind::Group, g.transform.rotation_deg, "")
                }
                SlideObject::Table(_) => (ObjectKind::Table, 0, ""),
                SlideObject::Chart(_) => (ObjectKind::Chart, 0, ""),
                SlideObject::Formula(_) => (ObjectKind::Formula, 0, ""),
                SlideObject::Connector(_) => (ObjectKind::Connector, 0, ""),
                SlideObject::UnsupportedEmbedded(_) => (ObjectKind::UnsupportedEmbedded, 0, ""),
            };
            let name = &object.meta().name;
            check_name(id, name)?;
            consume_characters(text, &mut remaining)?;
            objects.push(MorphObject {
                id,
                name: name.clone(),
                kind,
                parent: None,
                bounds: object.bounds(),
                rotation_deg: f64::from(rotation),
                opacity: 1.0,
                text: text.to_owned(),
            });
        }
        for object in &mut objects {
            object.parent = parents.get(&object.id).copied();
        }
        Ok(Self {
            id: registry.slide_id(),
            objects,
        })
    }
}

fn check_count(count: usize) -> Result<(), MorphError> {
    if count > MAX_OBJECTS {
        return Err(MorphError::TooManyObjects);
    }
    Ok(())
}

fn check_name(id: ObjectId, name: &str) -> Result<(), MorphError> {
    if name.len() > MAX_NAME_BYTES {
        return Err(MorphError::NameTooLong(id));
    }
    Ok(())
}

fn consume_characters(text: &str, remaining: &mut usize) -> Result<(), MorphError> {
    let count = text.chars().take(*remaining + 1).count();
    *remaining = remaining
        .checked_sub(count)
        .ok_or(MorphError::TooManyCharacters)?;
    Ok(())
}

/// Fractional EMUs in slide coordinates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FrameBounds {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

#[derive(Debug, PartialEq)]
pub struct ObjectFrame<'a> {
    pub track: &'a MorphMatch,
    pub bounds: Option<FrameBounds>,
    pub rotation_deg: f64,
    pub opacity: f64,
    pub runs: Vec<RunFrame<'a>>,
}

#[derive(Debug, PartialEq)]
pub struct MorphSnapshot<'a> {
    pub progress: f64,
    pub objects: Vec<ObjectFrame<'a>>,
}

fn lerp(a: f64, b: f64, t: f64) -> f64 {
    if t == 1.0 {
        b
    } else {
        (a + (b - a) * t).clamp(a.min(b), a.max(b))
    }
}
