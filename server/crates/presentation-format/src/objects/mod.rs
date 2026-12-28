//! Pure-library object model for the D03 shapes, groups, connectors, tables,
//! charts, formulas and embedded-object degradation slice (`#1033`).
//!
//! This module is intentionally independent of the `.pptx` byte editor in
//! `document.rs`/`slide.rs`: it owns a slide-scoped, deterministic object
//! registry with explicit identity, accessibility metadata, z-order, reading
//! order, grouped hierarchy, connectors, editable semantic objects and
//! fail-closed structural validation. Copying a selection to another slide
//! mints fresh IDs for every copied object and remaps internal connector
//! anchors onto the target slide; anchors leaving the selection are detached
//! to absolute free points with structured diagnostics, so relationships can
//! never point back across pages.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub use crate::model::{ObjectId, SlideId};

mod chart;
mod copy;
mod formula;
mod table;

pub use chart::{ChartError, ChartKind, ChartSeries, EditableChart};
pub use copy::{
    copy_selection_to_slide, duplicate_slide_objects, CopyDetachDiagnostic, CopyReport,
};
pub use formula::{EditableFormula, FormulaDisplayMode, FormulaError, FormulaSyntax};
pub use table::{EditableTable, TableCell, TableError, TableRange, MAX_TABLE_CELLS};

/// Lowest object id minted by [`ObjectRegistry`]. PowerPoint reserves id `1`
/// for the slide's root group, matching the crate's existing text shapes.
pub const FIRST_OBJECT_ID: u32 = 2;

/// Maximum nesting depth of groups created or accepted by this slice.
pub const MAX_GROUP_DEPTH: usize = 16;

/// Number of deterministic connection sites on every bounded object:
/// `0` top, `1` right, `2` bottom and `3` left.
pub const CONNECTOR_SITE_COUNT: u32 = 4;

/// Checked-geometry failure for [`Bounds`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeometryError {
    NegativeExtent,
    Overflow,
    InvalidSite(u32),
}

impl fmt::Display for GeometryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NegativeExtent => {
                formatter.write_str("bounds width and height must be non-negative")
            }
            Self::Overflow => formatter.write_str("checked geometry arithmetic overflowed"),
            Self::InvalidSite(site) => write!(formatter, "connection site {site} is not in 0..4"),
        }
    }
}

impl std::error::Error for GeometryError {}

/// Absolute point in slide coordinates (EMU).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Point {
    pub x: i64,
    pub y: i64,
}

impl Point {
    pub const fn new(x: i64, y: i64) -> Self {
        Self { x, y }
    }
}

/// Absolute object box in slide coordinates (EMU) with checked math.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    pub x: i64,
    pub y: i64,
    pub w: i64,
    pub h: i64,
}

impl Bounds {
    /// Construct a bounds box; negative extents are refused.
    pub fn new(x: i64, y: i64, w: i64, h: i64) -> Result<Self, GeometryError> {
        if w < 0 || h < 0 {
            return Err(GeometryError::NegativeExtent);
        }
        Ok(Self { x, y, w, h })
    }

    pub fn right(&self) -> Result<i64, GeometryError> {
        self.x.checked_add(self.w).ok_or(GeometryError::Overflow)
    }

    pub fn bottom(&self) -> Result<i64, GeometryError> {
        self.y.checked_add(self.h).ok_or(GeometryError::Overflow)
    }

    pub fn center_x(&self) -> Result<i64, GeometryError> {
        self.x
            .checked_add(self.w / 2)
            .ok_or(GeometryError::Overflow)
    }

    pub fn center_y(&self) -> Result<i64, GeometryError> {
        self.y
            .checked_add(self.h / 2)
            .ok_or(GeometryError::Overflow)
    }

    /// Translate every coordinate with checked arithmetic.
    pub fn translate(&self, dx: i64, dy: i64) -> Result<Self, GeometryError> {
        Ok(Self {
            x: self.x.checked_add(dx).ok_or(GeometryError::Overflow)?,
            y: self.y.checked_add(dy).ok_or(GeometryError::Overflow)?,
            w: self.w,
            h: self.h,
        })
    }

    /// Smallest box containing both inputs, computed with checked math.
    pub fn union(a: &Self, b: &Self) -> Result<Self, GeometryError> {
        let left = a.x.min(b.x);
        let top = a.y.min(b.y);
        let right = a.right()?.max(b.right()?);
        let bottom = a.bottom()?.max(b.bottom()?);
        let w = right.checked_sub(left).ok_or(GeometryError::Overflow)?;
        let h = bottom.checked_sub(top).ok_or(GeometryError::Overflow)?;
        Ok(Self {
            x: left,
            y: top,
            w,
            h,
        })
    }

    /// Deterministic connection site point: top, right, bottom, left midpoints.
    pub fn point_at_site(&self, site_index: u32) -> Result<Point, GeometryError> {
        match site_index {
            0 => Ok(Point::new(self.center_x()?, self.y)),
            1 => Ok(Point::new(self.right()?, self.center_y()?)),
            2 => Ok(Point::new(self.center_x()?, self.bottom()?)),
            3 => Ok(Point::new(self.x, self.center_y()?)),
            other => Err(GeometryError::InvalidSite(other)),
        }
    }
}

/// Shared identity and accessibility metadata carried by every object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub id: ObjectId,
    pub name: String,
    pub alt_text: Option<String>,
    pub decorative: bool,
    pub z_order: u32,
    pub reading_order: u32,
    // Orientation retained when a group is removed. Shapes keep their
    // rotation in ShapeObject, other bounded leaves keep both components here.
    leaf_transform: GroupTransform,
}

impl ObjectMeta {
    pub fn new(id: ObjectId, name: impl Into<String>) -> Self {
        Self {
            id,
            name: name.into(),
            alt_text: None,
            decorative: false,
            z_order: 0,
            reading_order: 0,
            leaf_transform: GroupTransform::default(),
        }
    }

    pub fn with_alt_text(mut self, alt_text: impl Into<String>) -> Self {
        self.alt_text = Some(alt_text.into());
        self
    }

    pub fn with_decorative(mut self, decorative: bool) -> Self {
        self.decorative = decorative;
        self
    }

    pub fn with_orders(mut self, z_order: u32, reading_order: u32) -> Self {
        self.z_order = z_order;
        self.reading_order = reading_order;
        self
    }
}

/// Geometry preset of a [`ShapeObject`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShapeGeometry {
    Rectangle,
    RoundedRectangle,
    Ellipse,
    Triangle,
    Diamond,
    Line,
    Custom(String),
}

/// Fill description of a [`ShapeObject`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShapeFill {
    None,
    Solid(String),
    Gradient { start: String, end: String },
}

/// Editable shape: geometry kind, bounds, fill, text and rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapeObject {
    pub meta: ObjectMeta,
    pub geometry: ShapeGeometry,
    pub bounds: Bounds,
    pub fill: ShapeFill,
    pub text: String,
    /// Rotation in whole degrees, accepted in `-360..=360`.
    pub rotation_deg: i32,
}

impl ShapeObject {
    pub fn new(
        meta: ObjectMeta,
        geometry: ShapeGeometry,
        bounds: Bounds,
        fill: ShapeFill,
        text: impl Into<String>,
    ) -> Self {
        Self {
            meta,
            geometry,
            bounds,
            fill,
            text: text.into(),
            rotation_deg: 0,
        }
    }

    pub fn with_rotation(mut self, rotation_deg: i32) -> Self {
        self.rotation_deg = rotation_deg;
        self
    }
}

/// Flip across the local axes, then rotate clockwise about the box center.
/// Group bounds union direct children's stored boxes and connector endpoints
/// before applying the group's own transform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GroupTransform {
    pub rotation_deg: i32,
    pub flip_horizontal: bool,
    pub flip_vertical: bool,
}

impl GroupTransform {
    fn compose(self, child: Self) -> Self {
        // A single reflection reverses the sense of the child's rotation.
        let angle = if self.flip_horizontal ^ self.flip_vertical {
            -child.rotation_deg
        } else {
            child.rotation_deg
        };
        Self {
            rotation_deg: (self.rotation_deg + angle) % 360,
            flip_horizontal: self.flip_horizontal ^ child.flip_horizontal,
            flip_vertical: self.flip_vertical ^ child.flip_vertical,
        }
    }

    // Transform the center, keeping the unrotated size. Doubled EMUs retain
    // half-unit centers and keep quarter turns exact even near i64 limits.
    fn place(self, pivot: Bounds, mut bounds: Bounds) -> Result<Bounds, GeometryError> {
        let cx = 2 * i128::from(pivot.x) + i128::from(pivot.w);
        let cy = 2 * i128::from(pivot.y) + i128::from(pivot.h);
        let dx = 2 * i128::from(bounds.x) + i128::from(bounds.w) - cx;
        let dy = 2 * i128::from(bounds.y) + i128::from(bounds.h) - cy;
        let x = if self.flip_horizontal { -dx } else { dx };
        let y = if self.flip_vertical { -dy } else { dy };
        let (rx, ry) = match self.rotation_deg.rem_euclid(360) {
            0 => (x, y),
            90 => (-y, x),
            180 => (-x, -y),
            270 => (y, -x),
            degrees => {
                let (sin, cos) = f64::from(degrees).to_radians().sin_cos();
                let (x, y) = (x as f64, y as f64);
                // Round up to a half EMU, then down to a whole EMU below.
                // Together these round to nearest, with exact ties down.
                (
                    (x * cos - y * sin).ceil() as i128,
                    (x * sin + y * cos).ceil() as i128,
                )
            }
        };
        let origin = |center: i128, extent: i64| {
            i64::try_from((center - i128::from(extent)).div_euclid(2))
                .map_err(|_| GeometryError::Overflow)
        };
        bounds.x = origin(cx + rx, bounds.w)?;
        bounds.y = origin(cy + ry, bounds.h)?;
        bounds.right()?;
        bounds.bottom()?;
        Ok(bounds)
    }

    fn point(self, pivot: Bounds, point: Point) -> Result<Point, GeometryError> {
        let placed = self.place(pivot, Bounds::new(point.x, point.y, 0, 0)?)?;
        Ok(Point::new(placed.x, placed.y))
    }
}

/// Nested group of objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupObject {
    pub meta: ObjectMeta,
    pub bounds: Bounds,
    pub children: Vec<ObjectId>,
    pub transform: GroupTransform,
}

/// Connector routing family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorRouting {
    Straight,
    Elbow,
    Curved,
}

/// One endpoint of a connector: either attached to a bounded object's
/// connection site on the same slide, or an absolute free point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorAnchor {
    Object { object: ObjectId, site_index: u32 },
    Free(Point),
}

/// Editable connector object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorObject {
    pub meta: ObjectMeta,
    pub routing: ConnectorRouting,
    pub start: Option<ConnectorAnchor>,
    pub end: Option<ConnectorAnchor>,
}

impl ConnectorObject {
    pub fn new(meta: ObjectMeta, routing: ConnectorRouting) -> Self {
        Self {
            meta,
            routing,
            start: None,
            end: None,
        }
    }
}

/// Unsupported embedded object preserved with explicit structured degradation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedEmbedded {
    pub meta: ObjectMeta,
    pub prog_id: String,
    pub content_type: String,
    pub fallback_alt_text: Option<String>,
    pub reason: String,
}

impl UnsupportedEmbedded {
    pub fn new(
        meta: ObjectMeta,
        prog_id: impl Into<String>,
        content_type: impl Into<String>,
        fallback_alt_text: Option<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            meta,
            prog_id: prog_id.into(),
            content_type: content_type.into(),
            fallback_alt_text,
            reason: reason.into(),
        }
    }

    /// Structured degradation report for this object. `editable` is always
    /// `false`; `fallback_alt_text` falls back to the object's alt text.
    pub fn degradation_diagnostic(&self) -> DegradationDiagnostic {
        DegradationDiagnostic {
            object_id: self.meta.id,
            prog_id: self.prog_id.clone(),
            content_type: self.content_type.clone(),
            fallback_alt_text: self
                .fallback_alt_text
                .clone()
                .or_else(|| self.meta.alt_text.clone()),
            reason: self.reason.clone(),
            editable: false,
        }
    }
}

/// Structured degradation report for one unsupported embedded object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DegradationDiagnostic {
    pub object_id: ObjectId,
    pub prog_id: String,
    pub content_type: String,
    pub fallback_alt_text: Option<String>,
    pub reason: String,
    pub editable: bool,
}

/// One slide object variant. Every variant carries shared [`ObjectMeta`]
/// (stable id, name, alt text, decorative flag, z-order and reading order).
#[derive(Debug, Clone, PartialEq)]
pub enum SlideObject {
    Shape(ShapeObject),
    Group(GroupObject),
    Connector(ConnectorObject),
    Table(EditableTable),
    Chart(EditableChart),
    Formula(EditableFormula),
    UnsupportedEmbedded(UnsupportedEmbedded),
}

impl SlideObject {
    pub fn meta(&self) -> &ObjectMeta {
        match self {
            Self::Shape(shape) => &shape.meta,
            Self::Group(group) => &group.meta,
            Self::Connector(connector) => &connector.meta,
            Self::Table(table) => &table.meta,
            Self::Chart(chart) => &chart.meta,
            Self::Formula(formula) => &formula.meta,
            Self::UnsupportedEmbedded(embedded) => &embedded.meta,
        }
    }

    pub fn meta_mut(&mut self) -> &mut ObjectMeta {
        match self {
            Self::Shape(shape) => &mut shape.meta,
            Self::Group(group) => &mut group.meta,
            Self::Connector(connector) => &mut connector.meta,
            Self::Table(table) => &mut table.meta,
            Self::Chart(chart) => &mut chart.meta,
            Self::Formula(formula) => &mut formula.meta,
            Self::UnsupportedEmbedded(embedded) => &mut embedded.meta,
        }
    }

    pub fn id(&self) -> ObjectId {
        self.meta().id
    }

    pub fn alt_text(&self) -> Option<&str> {
        self.meta().alt_text.as_deref()
    }

    pub fn decorative(&self) -> bool {
        self.meta().decorative
    }

    pub fn z_order(&self) -> u32 {
        self.meta().z_order
    }

    pub fn reading_order(&self) -> u32 {
        self.meta().reading_order
    }

    /// Local orientation about the stored center, excluding ancestor groups.
    pub fn transform(&self) -> GroupTransform {
        match self {
            Self::Group(group) => group.transform,
            Self::Shape(shape) => GroupTransform {
                rotation_deg: shape.rotation_deg,
                ..shape.meta.leaf_transform
            },
            Self::Table(_) | Self::Chart(_) | Self::Formula(_) => self.meta().leaf_transform,
            Self::Connector(_) | Self::UnsupportedEmbedded(_) => GroupTransform::default(),
        }
    }

    /// Stored absolute bounds for geometry-bearing objects. Connectors derive
    /// their geometry from endpoints and unsupported embeds carry no geometry.
    pub fn bounds(&self) -> Option<Bounds> {
        match self {
            Self::Shape(shape) => Some(shape.bounds),
            Self::Group(group) => Some(group.bounds),
            Self::Table(table) => Some(table.bounds),
            Self::Chart(chart) => Some(chart.bounds),
            Self::Formula(formula) => Some(formula.bounds),
            Self::Connector(_) | Self::UnsupportedEmbedded(_) => None,
        }
    }

    pub fn bounds_mut(&mut self) -> Option<&mut Bounds> {
        match self {
            Self::Shape(shape) => Some(&mut shape.bounds),
            Self::Group(group) => Some(&mut group.bounds),
            Self::Table(table) => Some(&mut table.bounds),
            Self::Chart(chart) => Some(&mut chart.bounds),
            Self::Formula(formula) => Some(&mut formula.bounds),
            Self::Connector(_) | Self::UnsupportedEmbedded(_) => None,
        }
    }

    pub fn degradation_diagnostic(&self) -> Option<DegradationDiagnostic> {
        match self {
            Self::UnsupportedEmbedded(embedded) => Some(embedded.degradation_diagnostic()),
            _ => None,
        }
    }
}

/// Why an object operation or structural validation was refused. Refused
/// operations never mutate the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectError {
    UnknownObject {
        slide: SlideId,
        object: ObjectId,
    },
    InvalidObjectId(ObjectId),
    DuplicateObjectId(ObjectId),
    IdSpaceExhausted,
    OrderSpaceExhausted,
    EmptySelection,
    DuplicateSelection(ObjectId),
    NestedSelection {
        object: ObjectId,
        ancestor: ObjectId,
    },
    CrossSlideAnchor {
        connector: ObjectId,
        expected_slide: SlideId,
        actual_slide: Option<SlideId>,
        target: ObjectId,
    },
    UnknownAnchorTarget {
        connector: ObjectId,
        target: ObjectId,
    },
    SelfAnchor {
        connector: ObjectId,
    },
    AnchorTargetNotConnectable {
        connector: ObjectId,
        target: ObjectId,
    },
    InvalidAnchorSite {
        connector: ObjectId,
        target: ObjectId,
        site_index: u32,
    },
    SelfGrouping(ObjectId),
    GroupCycle(ObjectId),
    GroupDepthExceeded {
        limit: usize,
    },
    EmptyGroup(ObjectId),
    DuplicateChild {
        group: ObjectId,
        child: ObjectId,
    },
    MultipleParents {
        child: ObjectId,
    },
    MissingChild {
        group: ObjectId,
        child: ObjectId,
    },
    MissingRoot(ObjectId),
    OrphanedChild(ObjectId),
    ObjectNotRoot(ObjectId),
    NotAGroup(ObjectId),
    NotAConnector(ObjectId),
    GroupChildHasNoGeometry {
        group: ObjectId,
        child: ObjectId,
    },
    /// The child union differs from the stored or requested group bounds.
    GroupBoundsMismatch {
        group: ObjectId,
    },
    ObjectHasNoGeometry(ObjectId),
    IdMismatch {
        key: ObjectId,
        object: ObjectId,
    },
    DuplicateReadingOrder {
        value: u32,
    },
    DuplicateZOrder {
        value: u32,
    },
    ReadingOrderCountMismatch {
        expected: usize,
        actual: usize,
    },
    InvalidRotation {
        object: ObjectId,
        degrees: i32,
    },
    InvalidUnsupportedEmbedded {
        object: ObjectId,
        detail: String,
    },
    InvalidAlignReference,
    WrongObjectKind {
        object: ObjectId,
        expected: &'static str,
    },
    Geometry {
        object: Option<ObjectId>,
        error: GeometryError,
    },
    Table {
        object: ObjectId,
        error: TableError,
    },
    Chart {
        object: ObjectId,
        error: ChartError,
    },
    Formula {
        object: ObjectId,
        error: FormulaError,
    },
}

impl fmt::Display for ObjectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownObject { slide, object } => {
                write!(formatter, "slide {slide} has no object {object}")
            }
            Self::InvalidObjectId(object) => {
                write!(formatter, "object id {object} is not a valid positive id")
            }
            Self::DuplicateObjectId(object) => {
                write!(formatter, "object id {object} is already used on this slide")
            }
            Self::IdSpaceExhausted => {
                formatter.write_str("no unused slide-local object id remains")
            }
            Self::OrderSpaceExhausted => {
                formatter.write_str("no unused z-order or reading-order value remains")
            }
            Self::EmptySelection => formatter.write_str("selection is empty"),
            Self::DuplicateSelection(object) => {
                write!(formatter, "selection lists object {object} more than once")
            }
            Self::NestedSelection { object, ancestor } => write!(
                formatter,
                "object {object} is nested inside selected ancestor {ancestor}"
            ),
            Self::CrossSlideAnchor {
                connector,
                expected_slide,
                actual_slide,
                target,
            } => match actual_slide {
                Some(actual) => write!(
                    formatter,
                    "connector {connector} endpoint on slide {expected_slide} references object {target} on slide {actual}"
                ),
                None => write!(
                    formatter,
                    "connector {connector} on slide {expected_slide} anchors object {target} that is not on this slide"
                ),
            },
            Self::UnknownAnchorTarget { connector, target } => write!(
                formatter,
                "connector {connector} anchors unknown object {target}"
            ),
            Self::SelfAnchor { connector } => {
                write!(formatter, "connector {connector} cannot anchor to itself")
            }
            Self::AnchorTargetNotConnectable { connector, target } => write!(
                formatter,
                "connector {connector} cannot anchor to object {target}, which has no connection geometry"
            ),
            Self::InvalidAnchorSite {
                connector,
                target,
                site_index,
            } => write!(
                formatter,
                "connector {connector} anchor to object {target} has invalid site {site_index}"
            ),
            Self::SelfGrouping(object) => {
                write!(formatter, "group {object} cannot contain itself")
            }
            Self::GroupCycle(object) => {
                write!(formatter, "group hierarchy contains a cycle at {object}")
            }
            Self::GroupDepthExceeded { limit } => {
                write!(formatter, "group nesting exceeds the limit of {limit}")
            }
            Self::EmptyGroup(object) => write!(formatter, "group {object} has no children"),
            Self::DuplicateChild { group, child } => {
                write!(formatter, "group {group} lists child {child} more than once")
            }
            Self::MultipleParents { child } => {
                write!(formatter, "object {child} belongs to more than one parent or is both root and child")
            }
            Self::MissingChild { group, child } => {
                write!(formatter, "group {group} references missing child {child}")
            }
            Self::MissingRoot(object) => {
                write!(formatter, "root list references missing object {object}")
            }
            Self::OrphanedChild(object) => {
                write!(formatter, "object {object} is not reachable from the slide roots")
            }
            Self::ObjectNotRoot(object) => {
                write!(formatter, "object {object} is not a root-level object")
            }
            Self::NotAGroup(object) => write!(formatter, "object {object} is not a group"),
            Self::NotAConnector(object) => {
                write!(formatter, "object {object} is not a connector")
            }
            Self::GroupChildHasNoGeometry { group, child } => write!(
                formatter,
                "group {group} child {child} has no stored geometry"
            ),
            Self::GroupBoundsMismatch { group } => write!(
                formatter,
                "group {group} children do not span the expected bounds"
            ),
            Self::ObjectHasNoGeometry(object) => write!(
                formatter,
                "object {object} has no stored geometry for this operation"
            ),
            Self::IdMismatch { key, object } => write!(
                formatter,
                "object stored under {key} carries id {object}"
            ),
            Self::DuplicateReadingOrder { value } => {
                write!(formatter, "reading order value {value} is used more than once")
            }
            Self::DuplicateZOrder { value } => {
                write!(formatter, "z-order value {value} is used more than once")
            }
            Self::ReadingOrderCountMismatch { expected, actual } => write!(
                formatter,
                "reading order permutation needs {expected} object(s), found {actual}"
            ),
            Self::InvalidRotation { object, degrees } => write!(
                formatter,
                "object {object} rotation {degrees} is outside -360..=360"
            ),
            Self::InvalidUnsupportedEmbedded { object, detail } => write!(
                formatter,
                "unsupported embedded object {object} is malformed: {detail}"
            ),
            Self::InvalidAlignReference => {
                formatter.write_str("alignment reference has non-positive dimensions")
            }
            Self::WrongObjectKind { object, expected } => {
                write!(formatter, "object {object} is not a {expected}")
            }
            Self::Geometry { object, error } => match object {
                Some(object) => write!(formatter, "object {object} geometry failed: {error}"),
                None => write!(formatter, "geometry failed: {error}"),
            },
            Self::Table { object, error } => {
                write!(formatter, "table object {object} failed: {error}")
            }
            Self::Chart { object, error } => {
                write!(formatter, "chart object {object} failed: {error}")
            }
            Self::Formula { object, error } => {
                write!(formatter, "formula object {object} failed: {error}")
            }
        }
    }
}

impl std::error::Error for ObjectError {}

/// Alignment mode for [`ObjectRegistry::align_objects`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlignMode {
    Left,
    CenterX,
    Right,
    Top,
    MiddleY,
    Bottom,
}

/// Reference box for alignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlignReference {
    /// The slide rectangle `(0, 0, width, height)` in EMU.
    Slide { width: i64, height: i64 },
    /// The union bounds of the selected objects.
    SelectionBounds,
    /// An explicit reference rectangle.
    Bounds(Bounds),
}

/// Connector endpoint accepted by [`ObjectRegistry::connect_objects`]. Object
/// endpoints carry their slide so cross-slide references are rejected even
/// when the numeric object id exists on both slides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorEndpoint {
    Object {
        slide: SlideId,
        object: ObjectId,
        site_index: u32,
    },
    Free(Point),
}

impl ConnectorEndpoint {
    pub const fn object(slide: SlideId, object: ObjectId, site_index: u32) -> Self {
        Self::Object {
            slide,
            object,
            site_index,
        }
    }

    pub const fn free(point: Point) -> Self {
        Self::Free(point)
    }
}

/// Which connector endpoint was detached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorSide {
    Start,
    End,
}

/// Why a connector anchor became a free endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetachReason {
    TargetRemoved,
    TargetUngrouped,
    TargetOutsideSelection,
}

/// Structured diagnostic emitted when a connector endpoint is detached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachDiagnostic {
    pub connector: ObjectId,
    pub side: ConnectorSide,
    pub previous: ConnectorAnchor,
    pub detached_to: Point,
    pub reason: DetachReason,
}

/// Result of [`ObjectRegistry::ungroup_object`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UngroupReport {
    pub ungrouped: ObjectId,
    pub promoted_children: Vec<ObjectId>,
    pub detached_anchors: Vec<DetachDiagnostic>,
}

/// Result of [`ObjectRegistry::remove_object`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveReport {
    pub removed: Vec<ObjectId>,
    pub detached_anchors: Vec<DetachDiagnostic>,
}

/// Slide-scoped, deterministic object registry. Objects include nested group
/// children; `roots` holds top-level membership while `objects` holds every
/// object exactly once.
#[derive(Debug, Clone, PartialEq)]
pub struct ObjectRegistry {
    slide: SlideId,
    next_id: Option<u32>,
    roots: BTreeSet<ObjectId>,
    objects: BTreeMap<ObjectId, SlideObject>,
}

impl ObjectRegistry {
    /// Create an empty registry for one slide.
    pub fn new(slide: SlideId) -> Self {
        Self {
            slide,
            next_id: Some(FIRST_OBJECT_ID),
            roots: BTreeSet::new(),
            objects: BTreeMap::new(),
        }
    }

    pub fn slide_id(&self) -> SlideId {
        self.slide
    }

    /// Total number of objects, including nested group children.
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    pub fn get(&self, id: ObjectId) -> Option<&SlideObject> {
        self.objects.get(&id)
    }

    /// Direct mutable access for leaf payload edits. Structural invariants are
    /// re-checked by [`validate_slide_objects`] and every registry operation.
    pub fn get_mut(&mut self, id: ObjectId) -> Option<&mut SlideObject> {
        self.objects.get_mut(&id)
    }

    pub fn contains(&self, id: ObjectId) -> bool {
        self.objects.contains_key(&id)
    }

    /// Root-level object ids ordered deterministically by z-order.
    pub fn root_ids(&self) -> Vec<ObjectId> {
        let mut ids: Vec<ObjectId> = self.roots.iter().copied().collect();
        ids.sort_by_key(|id| {
            (
                self.objects
                    .get(id)
                    .map_or(u32::MAX, |object| object.meta().z_order),
                *id,
            )
        });
        ids
    }

    /// Typed immutable table access.
    pub fn table(&self, id: ObjectId) -> Result<&EditableTable, ObjectError> {
        match self.objects.get(&id) {
            None => Err(ObjectError::UnknownObject {
                slide: self.slide,
                object: id,
            }),
            Some(SlideObject::Table(table)) => Ok(table),
            Some(_) => Err(ObjectError::WrongObjectKind {
                object: id,
                expected: "table",
            }),
        }
    }

    /// Typed mutable table access.
    pub fn table_mut(&mut self, id: ObjectId) -> Result<&mut EditableTable, ObjectError> {
        let slide = self.slide;
        match self.objects.get_mut(&id) {
            None => Err(ObjectError::UnknownObject { slide, object: id }),
            Some(SlideObject::Table(table)) => Ok(table),
            Some(_) => Err(ObjectError::WrongObjectKind {
                object: id,
                expected: "table",
            }),
        }
    }

    /// Typed immutable chart access.
    pub fn chart(&self, id: ObjectId) -> Result<&EditableChart, ObjectError> {
        match self.objects.get(&id) {
            None => Err(ObjectError::UnknownObject {
                slide: self.slide,
                object: id,
            }),
            Some(SlideObject::Chart(chart)) => Ok(chart),
            Some(_) => Err(ObjectError::WrongObjectKind {
                object: id,
                expected: "chart",
            }),
        }
    }

    /// Typed mutable chart access.
    pub fn chart_mut(&mut self, id: ObjectId) -> Result<&mut EditableChart, ObjectError> {
        let slide = self.slide;
        match self.objects.get_mut(&id) {
            None => Err(ObjectError::UnknownObject { slide, object: id }),
            Some(SlideObject::Chart(chart)) => Ok(chart),
            Some(_) => Err(ObjectError::WrongObjectKind {
                object: id,
                expected: "chart",
            }),
        }
    }

    /// Typed immutable formula access.
    pub fn formula(&self, id: ObjectId) -> Result<&EditableFormula, ObjectError> {
        match self.objects.get(&id) {
            None => Err(ObjectError::UnknownObject {
                slide: self.slide,
                object: id,
            }),
            Some(SlideObject::Formula(formula)) => Ok(formula),
            Some(_) => Err(ObjectError::WrongObjectKind {
                object: id,
                expected: "formula",
            }),
        }
    }

    /// Typed mutable formula access.
    pub fn formula_mut(&mut self, id: ObjectId) -> Result<&mut EditableFormula, ObjectError> {
        let slide = self.slide;
        match self.objects.get_mut(&id) {
            None => Err(ObjectError::UnknownObject { slide, object: id }),
            Some(SlideObject::Formula(formula)) => Ok(formula),
            Some(_) => Err(ObjectError::WrongObjectKind {
                object: id,
                expected: "formula",
            }),
        }
    }

    fn next_free_z(&self) -> Result<u32, ObjectError> {
        match self
            .objects
            .values()
            .map(|object| object.meta().z_order)
            .max()
        {
            None => Ok(0),
            Some(max) => max.checked_add(1).ok_or(ObjectError::OrderSpaceExhausted),
        }
    }

    fn next_free_reading(&self) -> Result<u32, ObjectError> {
        match self
            .objects
            .values()
            .map(|object| object.meta().reading_order)
            .max()
        {
            None => Ok(0),
            Some(max) => max.checked_add(1).ok_or(ObjectError::OrderSpaceExhausted),
        }
    }

    /// Mint the next unused positive slide-local object id.
    pub fn mint_id(&mut self) -> Result<ObjectId, ObjectError> {
        let mut candidate = self.next_id.ok_or(ObjectError::IdSpaceExhausted)?;
        loop {
            let id = ObjectId(candidate);
            if !self.objects.contains_key(&id) {
                self.next_id = candidate.checked_add(1);
                return Ok(id);
            }
            candidate = candidate
                .checked_add(1)
                .ok_or(ObjectError::IdSpaceExhausted)?;
        }
    }

    /// Mint fresh identity metadata with unique z-order and reading-order keys.
    pub fn mint_meta(&mut self, name: impl Into<String>) -> Result<ObjectMeta, ObjectError> {
        let z_order = self.next_free_z()?;
        let reading_order = self.next_free_reading()?;
        let id = self.mint_id()?;
        Ok(ObjectMeta::new(id, name).with_orders(z_order, reading_order))
    }

    /// Insert one object as a root (or a group that adopts existing roots as
    /// children), validating the whole candidate registry atomically.
    pub fn insert_object(&mut self, object: SlideObject) -> Result<ObjectId, ObjectError> {
        self.validate()?;
        let id = object.id();
        if id.0 == 0 {
            return Err(ObjectError::InvalidObjectId(id));
        }
        if self.objects.contains_key(&id) {
            return Err(ObjectError::DuplicateObjectId(id));
        }
        let mut work = self.clone();
        if let SlideObject::Group(group) = &object {
            if group.children.is_empty() {
                return Err(ObjectError::EmptyGroup(id));
            }
            let mut seen = BTreeSet::new();
            for &child in &group.children {
                if child == id {
                    return Err(ObjectError::SelfGrouping(id));
                }
                if !seen.insert(child) {
                    return Err(ObjectError::DuplicateChild { group: id, child });
                }
                if !work.objects.contains_key(&child) {
                    return Err(ObjectError::MissingChild { group: id, child });
                }
                if !work.roots.remove(&child) {
                    return Err(ObjectError::MultipleParents { child });
                }
            }
        }
        work.objects.insert(id, object);
        work.roots.insert(id);
        validate_slide_objects(&work)?;
        *self = work;
        Ok(id)
    }

    /// Set or clear alt text on any object.
    pub fn set_alt_text(
        &mut self,
        id: ObjectId,
        alt_text: Option<String>,
    ) -> Result<(), ObjectError> {
        let slide = self.slide;
        let object = self
            .objects
            .get_mut(&id)
            .ok_or(ObjectError::UnknownObject { slide, object: id })?;
        object.meta_mut().alt_text = alt_text;
        Ok(())
    }

    /// Set the decorative flag on any object.
    pub fn set_decorative(&mut self, id: ObjectId, decorative: bool) -> Result<(), ObjectError> {
        let slide = self.slide;
        let object = self
            .objects
            .get_mut(&id)
            .ok_or(ObjectError::UnknownObject { slide, object: id })?;
        object.meta_mut().decorative = decorative;
        Ok(())
    }

    /// Move an object so its stored bounds origin becomes `(x, y)`. Moving a
    /// group translates all descendants; moving a child recomputes ancestor
    /// group bounds. External anchors that prevent an exact translation
    /// cause the entire move to fail without changing any objects.
    pub fn move_object(&mut self, id: ObjectId, x: i64, y: i64) -> Result<(), ObjectError> {
        self.validate()?;
        let bounds = self
            .objects
            .get(&id)
            .ok_or(ObjectError::UnknownObject {
                slide: self.slide,
                object: id,
            })?
            .bounds()
            .ok_or(ObjectError::ObjectHasNoGeometry(id))?;
        let dx = x.checked_sub(bounds.x).ok_or(ObjectError::Geometry {
            object: Some(id),
            error: GeometryError::Overflow,
        })?;
        let dy = y.checked_sub(bounds.y).ok_or(ObjectError::Geometry {
            object: Some(id),
            error: GeometryError::Overflow,
        })?;
        self.translate_checked(id, dx, dy)
    }

    /// Translate an object and its descendants by `(dx, dy)` with checked math.
    pub fn move_by(&mut self, id: ObjectId, dx: i64, dy: i64) -> Result<(), ObjectError> {
        self.validate()?;
        self.translate_checked(id, dx, dy)
    }

    fn translate_checked(&mut self, id: ObjectId, dx: i64, dy: i64) -> Result<(), ObjectError> {
        let expected = self
            .objects
            .get(&id)
            .ok_or(ObjectError::UnknownObject {
                slide: self.slide,
                object: id,
            })?
            .bounds()
            .ok_or(ObjectError::ObjectHasNoGeometry(id))?
            .translate(dx, dy)
            .map_err(|error| ObjectError::Geometry {
                object: Some(id),
                error,
            })?;
        let mut work = self.clone();
        translate_subtree(&mut work, id, dx, dy)?;
        self.commit_translations(work, &[(id, expected)])
    }

    fn commit_translations(
        &mut self,
        mut work: Self,
        requested: &[(ObjectId, Bounds)],
    ) -> Result<(), ObjectError> {
        // An external target can move in the same alignment. Check each
        // selected group's entire box only after all targets have settled.
        refresh_group_bounds(&mut work)?;
        for &(id, expected) in requested {
            if matches!(work.get(id), Some(SlideObject::Group(group)) if group.bounds != expected) {
                return Err(ObjectError::GroupBoundsMismatch { group: id });
            }
        }
        validate_slide_objects(&work)?;
        *self = work;
        Ok(())
    }

    /// Align selected objects relative to the slide, the selection union or an
    /// explicit bounds box. Nested selections are refused to keep moves exact.
    pub fn align_objects(
        &mut self,
        ids: &[ObjectId],
        mode: AlignMode,
        reference: AlignReference,
    ) -> Result<(), ObjectError> {
        self.validate()?;
        if ids.is_empty() {
            return Err(ObjectError::EmptySelection);
        }
        let mut seen = BTreeSet::new();
        let mut bounds_list: Vec<(ObjectId, Bounds)> = Vec::new();
        for &id in ids {
            if !seen.insert(id) {
                return Err(ObjectError::DuplicateSelection(id));
            }
            let bounds = self
                .objects
                .get(&id)
                .ok_or(ObjectError::UnknownObject {
                    slide: self.slide,
                    object: id,
                })?
                .bounds()
                .ok_or(ObjectError::ObjectHasNoGeometry(id))?;
            bounds_list.push((id, bounds));
        }
        let parents = build_parent_map(&self.objects);
        for &id in ids {
            let mut cursor = id;
            while let Some(&parent) = parents.get(&cursor) {
                if seen.contains(&parent) {
                    return Err(ObjectError::NestedSelection {
                        object: id,
                        ancestor: parent,
                    });
                }
                cursor = parent;
            }
        }
        let reference_bounds = match reference {
            AlignReference::Slide { width, height } => {
                if width <= 0 || height <= 0 {
                    return Err(ObjectError::InvalidAlignReference);
                }
                Bounds {
                    x: 0,
                    y: 0,
                    w: width,
                    h: height,
                }
            }
            AlignReference::Bounds(bounds) => {
                if bounds.w < 0 || bounds.h < 0 {
                    return Err(ObjectError::InvalidAlignReference);
                }
                bounds
            }
            AlignReference::SelectionBounds => {
                let mut iter = bounds_list.iter().map(|(_, bounds)| *bounds);
                let first = iter.next().ok_or(ObjectError::EmptySelection)?;
                let mut accumulated = first;
                for bounds in iter {
                    accumulated = Bounds::union(&accumulated, &bounds).map_err(|error| {
                        ObjectError::Geometry {
                            object: None,
                            error,
                        }
                    })?;
                }
                accumulated
            }
        };
        let mut work = self.clone();
        for (id, bounds) in &mut bounds_list {
            let object_error = |error: GeometryError| ObjectError::Geometry {
                object: Some(*id),
                error,
            };
            let (dx, dy) = match mode {
                AlignMode::Left => {
                    let target_x = reference_bounds.x;
                    (
                        target_x
                            .checked_sub(bounds.x)
                            .ok_or_else(|| object_error(GeometryError::Overflow))?,
                        0,
                    )
                }
                AlignMode::CenterX => {
                    let offset = reference_bounds
                        .w
                        .checked_sub(bounds.w)
                        .ok_or_else(|| object_error(GeometryError::Overflow))?;
                    let target_x = reference_bounds
                        .x
                        .checked_add(offset / 2)
                        .ok_or_else(|| object_error(GeometryError::Overflow))?;
                    (
                        target_x
                            .checked_sub(bounds.x)
                            .ok_or_else(|| object_error(GeometryError::Overflow))?,
                        0,
                    )
                }
                AlignMode::Right => {
                    let reference_right =
                        reference_bounds
                            .right()
                            .map_err(|error| ObjectError::Geometry {
                                object: None,
                                error,
                            })?;
                    let object_right = bounds.right().map_err(object_error)?;
                    (
                        reference_right
                            .checked_sub(object_right)
                            .ok_or_else(|| object_error(GeometryError::Overflow))?,
                        0,
                    )
                }
                AlignMode::Top => {
                    let target_y = reference_bounds.y;
                    (
                        0,
                        target_y
                            .checked_sub(bounds.y)
                            .ok_or_else(|| object_error(GeometryError::Overflow))?,
                    )
                }
                AlignMode::MiddleY => {
                    let offset = reference_bounds
                        .h
                        .checked_sub(bounds.h)
                        .ok_or_else(|| object_error(GeometryError::Overflow))?;
                    let target_y = reference_bounds
                        .y
                        .checked_add(offset / 2)
                        .ok_or_else(|| object_error(GeometryError::Overflow))?;
                    (
                        0,
                        target_y
                            .checked_sub(bounds.y)
                            .ok_or_else(|| object_error(GeometryError::Overflow))?,
                    )
                }
                AlignMode::Bottom => {
                    let reference_bottom =
                        reference_bounds
                            .bottom()
                            .map_err(|error| ObjectError::Geometry {
                                object: None,
                                error,
                            })?;
                    let object_bottom = bounds.bottom().map_err(object_error)?;
                    (
                        0,
                        reference_bottom
                            .checked_sub(object_bottom)
                            .ok_or_else(|| object_error(GeometryError::Overflow))?,
                    )
                }
            };
            *bounds = bounds.translate(dx, dy).map_err(object_error)?;
            translate_subtree(&mut work, *id, dx, dy)?;
        }
        self.commit_translations(work, &bounds_list)
    }

    /// Group root-level objects into a fresh group. Relative z-order and
    /// reading order among the selected objects are preserved and the group is
    /// inserted into both global orderings deterministically.
    pub fn group_objects(&mut self, ids: &[ObjectId]) -> Result<ObjectId, ObjectError> {
        let mut work = self.clone();
        let id = work.mint_id()?;
        let meta = ObjectMeta::new(id, format!("Group {}", id.0));
        work.group_objects_with_meta(meta, ids)?;
        *self = work;
        Ok(id)
    }

    /// Group root-level objects using caller-supplied group identity and
    /// accessibility metadata. Group id collision, self-grouping, missing or
    /// non-root members, cycles and the nesting-depth limit fail closed.
    pub fn group_objects_with_meta(
        &mut self,
        mut group_meta: ObjectMeta,
        ids: &[ObjectId],
    ) -> Result<ObjectId, ObjectError> {
        self.validate()?;
        if ids.is_empty() {
            return Err(ObjectError::EmptySelection);
        }
        let group_id = group_meta.id;
        if group_id.0 == 0 {
            return Err(ObjectError::InvalidObjectId(group_id));
        }
        if ids.contains(&group_id) {
            return Err(ObjectError::SelfGrouping(group_id));
        }
        if self.objects.contains_key(&group_id) {
            return Err(ObjectError::DuplicateObjectId(group_id));
        }
        let mut selected = BTreeSet::new();
        for &id in ids {
            if !selected.insert(id) {
                return Err(ObjectError::DuplicateSelection(id));
            }
            if !self.objects.contains_key(&id) {
                return Err(ObjectError::UnknownObject {
                    slide: self.slide,
                    object: id,
                });
            }
            if !self.roots.contains(&id) {
                return Err(ObjectError::ObjectNotRoot(id));
            }
        }
        let mut max_depth = 0usize;
        for &id in ids {
            let depth = subtree_group_depth(&self.objects, id, self.slide)?;
            max_depth = max_depth.max(depth);
        }
        if max_depth
            .checked_add(1)
            .is_none_or(|depth| depth > MAX_GROUP_DEPTH)
        {
            return Err(ObjectError::GroupDepthExceeded {
                limit: MAX_GROUP_DEPTH,
            });
        }
        let mut child_ids: Vec<ObjectId> = ids.to_vec();
        child_ids.sort_by_key(|id| {
            (
                self.objects
                    .get(id)
                    .map_or(u32::MAX, |object| object.meta().z_order),
                *id,
            )
        });
        let parents = build_parent_map(&self.objects);
        let bounds = group_bounds(&self.objects, &parents, group_id, &child_ids).map_err(
            |error| match error {
                ObjectError::GroupChildHasNoGeometry { child, .. } => {
                    ObjectError::ObjectHasNoGeometry(child)
                }
                other => other,
            },
        )?;
        let mut work = self.clone();
        for &id in &child_ids {
            work.roots.remove(&id);
        }
        group_meta.z_order = 0;
        group_meta.reading_order = 0;
        work.objects.insert(
            group_id,
            SlideObject::Group(GroupObject {
                meta: group_meta,
                bounds,
                children: child_ids.clone(),
                transform: GroupTransform::default(),
            }),
        );
        work.roots.insert(group_id);
        let mut reading: Vec<ObjectId> = work
            .objects
            .keys()
            .copied()
            .filter(|id| *id != group_id)
            .collect();
        reading.sort_by_key(|id| {
            (
                work.objects
                    .get(id)
                    .map_or(u32::MAX, |object| object.meta().reading_order),
                *id,
            )
        });
        let reading_insert = reading
            .iter()
            .position(|id| selected.contains(id))
            .unwrap_or(reading.len());
        reading.insert(reading_insert, group_id);
        assign_reading_order(&mut work, &reading)?;
        let mut painting: Vec<ObjectId> = work
            .objects
            .keys()
            .copied()
            .filter(|id| *id != group_id)
            .collect();
        painting.sort_by_key(|id| {
            (
                work.objects
                    .get(id)
                    .map_or(u32::MAX, |object| object.meta().z_order),
                *id,
            )
        });
        let painting_insert = painting
            .iter()
            .rposition(|id| selected.contains(id))
            .map_or(painting.len(), |position| position + 1);
        painting.insert(painting_insert, group_id);
        assign_z_order(&mut work, &painting)?;
        validate_slide_objects(&work)?;
        *self = work;
        Ok(group_id)
    }

    /// Promote children, composing the removed group's orientation into each
    /// child. Anchors on the removed group detach at their previous sites.
    pub fn ungroup_object(&mut self, id: ObjectId) -> Result<UngroupReport, ObjectError> {
        self.validate()?;
        let group = match self.objects.get(&id) {
            None => {
                return Err(ObjectError::UnknownObject {
                    slide: self.slide,
                    object: id,
                })
            }
            Some(SlideObject::Group(group)) => group,
            Some(_) => return Err(ObjectError::NotAGroup(id)),
        };
        let children = group.children.clone();
        let parents = build_parent_map(&self.objects);
        let mut work = self.clone();
        if group.transform != GroupTransform::default() {
            for &child in &children {
                promote_child(&mut work, child, group)?;
            }
        }
        let detached_anchors = self.detach_targets(
            &mut work,
            &BTreeSet::from([id]),
            DetachReason::TargetUngrouped,
        )?;
        let was_root = work.roots.remove(&id);
        if !was_root {
            let parent = parents
                .get(&id)
                .copied()
                .ok_or(ObjectError::OrphanedChild(id))?;
            if let Some(SlideObject::Group(parent_group)) = work.objects.get_mut(&parent) {
                let position = parent_group
                    .children
                    .iter()
                    .position(|child| *child == id)
                    .ok_or(ObjectError::MissingChild {
                        group: parent,
                        child: id,
                    })?;
                parent_group
                    .children
                    .splice(position..=position, children.iter().copied());
            } else {
                return Err(ObjectError::NotAGroup(parent));
            }
        } else {
            for child in &children {
                work.roots.insert(*child);
            }
        }
        work.objects.remove(&id);
        refresh_group_bounds(&mut work)?;
        work.normalize_orders()?;
        validate_slide_objects(&work)?;
        *self = work;
        Ok(UngroupReport {
            ungrouped: id,
            promoted_children: children,
            detached_anchors,
        })
    }

    /// Bind both endpoints of an existing connector. Both object endpoints must
    /// exist on this slide and be connectable; cross-slide endpoints are
    /// rejected explicitly even when the numeric id exists locally.
    pub fn connect_objects(
        &mut self,
        connector_id: ObjectId,
        start: ConnectorEndpoint,
        end: ConnectorEndpoint,
    ) -> Result<(), ObjectError> {
        self.validate()?;
        match self.objects.get(&connector_id) {
            None => {
                return Err(ObjectError::UnknownObject {
                    slide: self.slide,
                    object: connector_id,
                })
            }
            Some(SlideObject::Connector(_)) => {}
            Some(_) => return Err(ObjectError::NotAConnector(connector_id)),
        }
        let start_anchor = self.resolve_endpoint(connector_id, start)?;
        let end_anchor = self.resolve_endpoint(connector_id, end)?;
        let mut work = self.clone();
        let connector = match work.objects.get_mut(&connector_id) {
            Some(SlideObject::Connector(connector)) => connector,
            _ => return Err(ObjectError::NotAConnector(connector_id)),
        };
        connector.start = Some(start_anchor);
        connector.end = Some(end_anchor);
        refresh_group_bounds(&mut work)?;
        validate_slide_objects(&work)?;
        *self = work;
        Ok(())
    }

    fn resolve_endpoint(
        &self,
        connector_id: ObjectId,
        endpoint: ConnectorEndpoint,
    ) -> Result<ConnectorAnchor, ObjectError> {
        match endpoint {
            ConnectorEndpoint::Free(point) => Ok(ConnectorAnchor::Free(point)),
            ConnectorEndpoint::Object {
                slide,
                object,
                site_index,
            } => {
                if slide != self.slide {
                    return Err(ObjectError::CrossSlideAnchor {
                        connector: connector_id,
                        expected_slide: self.slide,
                        actual_slide: Some(slide),
                        target: object,
                    });
                }
                if object == connector_id {
                    return Err(ObjectError::SelfAnchor {
                        connector: connector_id,
                    });
                }
                if !self.objects.contains_key(&object) {
                    return Err(ObjectError::UnknownObject {
                        slide: self.slide,
                        object,
                    });
                }
                resolve_anchor_point(
                    &self.objects,
                    connector_id,
                    ConnectorAnchor::Object { object, site_index },
                )?;
                Ok(ConnectorAnchor::Object { object, site_index })
            }
        }
    }

    /// Remove a root-level object (and, for a group, its entire subtree).
    /// Connectors anchored to any removed object are detached to absolute free
    /// points before removal and reported in the structured result.
    pub fn remove_object(&mut self, id: ObjectId) -> Result<RemoveReport, ObjectError> {
        self.validate()?;
        if !self.objects.contains_key(&id) {
            return Err(ObjectError::UnknownObject {
                slide: self.slide,
                object: id,
            });
        }
        if !self.roots.contains(&id) {
            return Err(ObjectError::ObjectNotRoot(id));
        }
        let mut removed_set = BTreeSet::new();
        let mut stack = vec![id];
        while let Some(current) = stack.pop() {
            if !removed_set.insert(current) {
                continue;
            }
            if let Some(SlideObject::Group(group)) = self.objects.get(&current) {
                for child in &group.children {
                    stack.push(*child);
                }
            }
        }
        let mut removed: Vec<ObjectId> = removed_set.iter().copied().collect();
        removed.sort_by_key(|object| {
            self.objects
                .get(object)
                .map_or(u32::MAX, |entry| entry.meta().reading_order)
        });
        let mut work = self.clone();
        let detached_anchors =
            self.detach_targets(&mut work, &removed_set, DetachReason::TargetRemoved)?;
        for removed_id in &removed_set {
            work.objects.remove(removed_id);
            work.roots.remove(removed_id);
        }
        refresh_group_bounds(&mut work)?;
        work.normalize_orders()?;
        validate_slide_objects(&work)?;
        *self = work;
        Ok(RemoveReport {
            removed,
            detached_anchors,
        })
    }

    fn detach_targets(
        &self,
        work: &mut Self,
        removed: &BTreeSet<ObjectId>,
        reason: DetachReason,
    ) -> Result<Vec<DetachDiagnostic>, ObjectError> {
        let parents = build_parent_map(&self.objects);
        let mut diagnostics = Vec::new();
        for (&id, entry) in &mut work.objects {
            let SlideObject::Connector(connector) = entry else {
                continue;
            };
            if removed.contains(&id) {
                continue;
            }
            for (side, slot) in [
                (ConnectorSide::Start, &mut connector.start),
                (ConnectorSide::End, &mut connector.end),
            ] {
                let Some(anchor @ ConnectorAnchor::Object { object, .. }) = *slot else {
                    continue;
                };
                if removed.contains(&object) {
                    let point = anchor_in_frame(
                        &self.objects,
                        &parents,
                        id,
                        anchor,
                        parents.get(&id).copied(),
                    )?;
                    *slot = Some(ConnectorAnchor::Free(point));
                    diagnostics.push(DetachDiagnostic {
                        connector: id,
                        side,
                        previous: anchor,
                        detached_to: point,
                        reason,
                    });
                }
            }
        }
        Ok(diagnostics)
    }

    /// Replace the explicit reading order with a full permutation of every
    /// object id (including nested children).
    pub fn reorder_reading_order(&mut self, ordered_ids: &[ObjectId]) -> Result<(), ObjectError> {
        self.validate()?;
        if ordered_ids.len() != self.objects.len() {
            return Err(ObjectError::ReadingOrderCountMismatch {
                expected: self.objects.len(),
                actual: ordered_ids.len(),
            });
        }
        let mut seen = BTreeSet::new();
        for &id in ordered_ids {
            if !self.objects.contains_key(&id) {
                return Err(ObjectError::UnknownObject {
                    slide: self.slide,
                    object: id,
                });
            }
            if !seen.insert(id) {
                return Err(ObjectError::DuplicateSelection(id));
            }
        }
        let mut work = self.clone();
        for (index, &id) in ordered_ids.iter().enumerate() {
            let value = u32::try_from(index).map_err(|_| ObjectError::OrderSpaceExhausted)?;
            let object = work
                .objects
                .get_mut(&id)
                .ok_or(ObjectError::UnknownObject {
                    slide: self.slide,
                    object: id,
                })?;
            object.meta_mut().reading_order = value;
        }
        validate_slide_objects(&work)?;
        *self = work;
        Ok(())
    }

    /// Deterministic, duplicate-free traversal in explicit reading order.
    pub fn reading_order_sequence(&self) -> Result<Vec<ObjectId>, ObjectError> {
        validate_slide_objects(self)?;
        let mut entries: Vec<(u32, ObjectId)> = self
            .objects
            .values()
            .map(|object| (object.meta().reading_order, object.id()))
            .collect();
        entries.sort_by_key(|(order, id)| (*order, *id));
        Ok(entries.into_iter().map(|(_, id)| id).collect())
    }

    /// Deterministic, duplicate-free traversal in explicit z-order.
    pub fn z_order_sequence(&self) -> Result<Vec<ObjectId>, ObjectError> {
        validate_slide_objects(self)?;
        let mut entries: Vec<(u32, ObjectId)> = self
            .objects
            .values()
            .map(|object| (object.meta().z_order, object.id()))
            .collect();
        entries.sort_by_key(|(order, id)| (*order, *id));
        Ok(entries.into_iter().map(|(_, id)| id).collect())
    }

    /// Structured degradation diagnostics for every unsupported embedded object
    /// in deterministic reading order. Unsupported objects remain present.
    pub fn degradation_diagnostics(&self) -> Result<Vec<DegradationDiagnostic>, ObjectError> {
        let sequence = self.reading_order_sequence()?;
        let mut diagnostics = Vec::new();
        for id in sequence {
            if let Some(object) = self.objects.get(&id) {
                if let Some(diagnostic) = object.degradation_diagnostic() {
                    diagnostics.push(diagnostic);
                }
            }
        }
        Ok(diagnostics)
    }

    /// Copy a selection to another slide's registry via [`copy_selection_to_slide`].
    pub fn copy_selection_to(
        &self,
        selection: &[ObjectId],
        target: &mut ObjectRegistry,
    ) -> Result<CopyReport, ObjectError> {
        copy_selection_to_slide(self, selection, target)
    }

    /// Validate the registry structurally (see [`validate_slide_objects`]).
    pub fn validate(&self) -> Result<(), ObjectError> {
        validate_slide_objects(self)
    }

    fn normalize_orders(&mut self) -> Result<(), ObjectError> {
        let slide = self.slide;
        let mut reading: Vec<ObjectId> = self.objects.keys().copied().collect();
        reading.sort_by_key(|id| {
            (
                self.objects
                    .get(id)
                    .map_or(u32::MAX, |object| object.meta().reading_order),
                *id,
            )
        });
        for (rank, id) in reading.iter().enumerate() {
            let value = u32::try_from(rank).map_err(|_| ObjectError::OrderSpaceExhausted)?;
            let object = self
                .objects
                .get_mut(id)
                .ok_or(ObjectError::UnknownObject { slide, object: *id })?;
            object.meta_mut().reading_order = value;
        }
        let mut painting: Vec<ObjectId> = self.objects.keys().copied().collect();
        painting.sort_by_key(|id| {
            (
                self.objects
                    .get(id)
                    .map_or(u32::MAX, |object| object.meta().z_order),
                *id,
            )
        });
        for (rank, id) in painting.iter().enumerate() {
            let value = u32::try_from(rank).map_err(|_| ObjectError::OrderSpaceExhausted)?;
            let object = self
                .objects
                .get_mut(id)
                .ok_or(ObjectError::UnknownObject { slide, object: *id })?;
            object.meta_mut().z_order = value;
        }
        Ok(())
    }
}

fn assign_reading_order(
    registry: &mut ObjectRegistry,
    order: &[ObjectId],
) -> Result<(), ObjectError> {
    let slide = registry.slide;
    for (rank, id) in order.iter().enumerate() {
        let value = u32::try_from(rank).map_err(|_| ObjectError::OrderSpaceExhausted)?;
        let object = registry
            .objects
            .get_mut(id)
            .ok_or(ObjectError::UnknownObject { slide, object: *id })?;
        object.meta_mut().reading_order = value;
    }
    Ok(())
}

fn assign_z_order(registry: &mut ObjectRegistry, order: &[ObjectId]) -> Result<(), ObjectError> {
    let slide = registry.slide;
    for (rank, id) in order.iter().enumerate() {
        let value = u32::try_from(rank).map_err(|_| ObjectError::OrderSpaceExhausted)?;
        let object = registry
            .objects
            .get_mut(id)
            .ok_or(ObjectError::UnknownObject { slide, object: *id })?;
        object.meta_mut().z_order = value;
    }
    Ok(())
}

fn build_parent_map(objects: &BTreeMap<ObjectId, SlideObject>) -> BTreeMap<ObjectId, ObjectId> {
    let mut parents = BTreeMap::new();
    for (group_id, object) in objects {
        if let SlideObject::Group(group) = object {
            for child in &group.children {
                parents.entry(*child).or_insert(*group_id);
            }
        }
    }
    parents
}

pub(super) fn resolve_anchor_point(
    objects: &BTreeMap<ObjectId, SlideObject>,
    connector: ObjectId,
    anchor: ConnectorAnchor,
) -> Result<Point, ObjectError> {
    anchor_in_frame(objects, &build_parent_map(objects), connector, anchor, None)
}

// Stop at the first shared group. Its transform applies to the connector and
// target together and must not enter the group's own child-union bounds.
fn target_parents(
    parents: &BTreeMap<ObjectId, ObjectId>,
    target: ObjectId,
    container: Option<ObjectId>,
) -> impl Iterator<Item = ObjectId> + '_ {
    std::iter::successors(parents.get(&target).copied(), move |id| {
        parents.get(id).copied()
    })
    .take(MAX_GROUP_DEPTH)
    .take_while(move |parent| {
        !std::iter::successors(container, |id| parents.get(id).copied())
            .take(MAX_GROUP_DEPTH)
            .any(|id| id == *parent)
    })
}

fn anchor_in_frame(
    objects: &BTreeMap<ObjectId, SlideObject>,
    parents: &BTreeMap<ObjectId, ObjectId>,
    connector: ObjectId,
    anchor: ConnectorAnchor,
    container: Option<ObjectId>,
) -> Result<Point, ObjectError> {
    let (object, site_index) = match anchor {
        ConnectorAnchor::Free(point) => return Ok(point),
        ConnectorAnchor::Object { object, site_index } => (object, site_index),
    };
    let target = objects
        .get(&object)
        .ok_or(ObjectError::UnknownAnchorTarget {
            connector,
            target: object,
        })?;
    let bounds = target
        .bounds()
        .ok_or(ObjectError::AnchorTargetNotConnectable {
            connector,
            target: object,
        })?;
    if site_index >= CONNECTOR_SITE_COUNT {
        return Err(ObjectError::InvalidAnchorSite {
            connector,
            target: object,
            site_index,
        });
    }
    let geometry = |error| ObjectError::Geometry {
        object: Some(connector),
        error,
    };
    let site = bounds.point_at_site(site_index).map_err(geometry)?;
    let mut point = target.transform().point(bounds, site).map_err(geometry)?;
    for parent in target_parents(parents, object, container) {
        let Some(SlideObject::Group(group)) = objects.get(&parent) else {
            return Err(ObjectError::NotAGroup(parent));
        };
        point = group
            .transform
            .point(group.bounds, point)
            .map_err(geometry)?;
    }
    Ok(point)
}

fn subtree_group_depth(
    objects: &BTreeMap<ObjectId, SlideObject>,
    id: ObjectId,
    slide: SlideId,
) -> Result<usize, ObjectError> {
    match objects
        .get(&id)
        .ok_or(ObjectError::UnknownObject { slide, object: id })?
    {
        SlideObject::Group(group) => {
            let mut depth = 0usize;
            for child in &group.children {
                let child_depth = subtree_group_depth(objects, *child, slide)?;
                if child_depth > depth {
                    depth = child_depth;
                }
            }
            depth.checked_add(1).ok_or(ObjectError::GroupDepthExceeded {
                limit: MAX_GROUP_DEPTH,
            })
        }
        _ => Ok(0),
    }
}

fn map_free_points(
    connector: &mut ConnectorObject,
    map: impl Fn(Point) -> Result<Point, GeometryError>,
) -> Result<(), ObjectError> {
    for anchor in [&mut connector.start, &mut connector.end]
        .into_iter()
        .flatten()
    {
        if let ConnectorAnchor::Free(point) = anchor {
            *point = map(*point).map_err(|error| ObjectError::Geometry {
                object: Some(connector.meta.id),
                error,
            })?;
        }
    }
    Ok(())
}

fn translate_subtree(
    registry: &mut ObjectRegistry,
    id: ObjectId,
    dx: i64,
    dy: i64,
) -> Result<(), ObjectError> {
    let object = registry
        .objects
        .get_mut(&id)
        .ok_or(ObjectError::UnknownObject {
            slide: registry.slide,
            object: id,
        })?;
    match object {
        SlideObject::Connector(connector) => map_free_points(connector, |point| {
            Ok(Point::new(
                point.x.checked_add(dx).ok_or(GeometryError::Overflow)?,
                point.y.checked_add(dy).ok_or(GeometryError::Overflow)?,
            ))
        }),
        SlideObject::Group(group) => {
            // Bounds are rebuilt once all targets have reached their new positions.
            for child in group.children.clone() {
                translate_subtree(registry, child, dx, dy)?;
            }
            Ok(())
        }
        _ => {
            let bounds = object
                .bounds_mut()
                .ok_or(ObjectError::ObjectHasNoGeometry(id))?;
            *bounds = bounds
                .translate(dx, dy)
                .map_err(|error| ObjectError::Geometry {
                    object: Some(id),
                    error,
                })?;
            Ok(())
        }
    }
}

fn promote_child(
    registry: &mut ObjectRegistry,
    id: ObjectId,
    parent: &GroupObject,
) -> Result<(), ObjectError> {
    let child = registry
        .objects
        .get_mut(&id)
        .ok_or(ObjectError::MissingChild {
            group: parent.meta.id,
            child: id,
        })?;
    if let SlideObject::Connector(connector) = child {
        return map_free_points(connector, |p| parent.transform.point(parent.bounds, p));
    }
    let bounds = child.bounds().ok_or(ObjectError::ObjectHasNoGeometry(id))?;
    let geometry = |error| ObjectError::Geometry {
        object: Some(id),
        error,
    };
    let placed = parent
        .transform
        .place(parent.bounds, bounds)
        .map_err(geometry)?;
    let transform = parent.transform.compose(child.transform());
    if let SlideObject::Group(group) = child {
        // Move its center and compose once. Descendants remain in the nested
        // group's unrotated coordinate system until it too is ungrouped.
        group.transform = transform;
        // A copy can cross several omitted ancestors before the final union
        // refresh. The next placement must use the newly translated center.
        group.bounds = placed;
        let dx = placed
            .x
            .checked_sub(bounds.x)
            .ok_or_else(|| geometry(GeometryError::Overflow))?;
        let dy = placed
            .y
            .checked_sub(bounds.y)
            .ok_or_else(|| geometry(GeometryError::Overflow))?;
        return translate_subtree(registry, id, dx, dy);
    }
    *child
        .bounds_mut()
        .ok_or(ObjectError::ObjectHasNoGeometry(id))? = placed;
    if let SlideObject::Shape(shape) = child {
        shape.rotation_deg = transform.rotation_deg;
        shape.meta.leaf_transform = GroupTransform {
            rotation_deg: 0,
            ..transform
        };
    } else {
        child.meta_mut().leaf_transform = transform;
    }
    Ok(())
}

fn group_bounds(
    objects: &BTreeMap<ObjectId, SlideObject>,
    parents: &BTreeMap<ObjectId, ObjectId>,
    group: ObjectId,
    children: &[ObjectId],
) -> Result<Bounds, ObjectError> {
    let geometry = |error| ObjectError::Geometry {
        object: Some(group),
        error,
    };
    let mut union = None;
    for &child in children {
        let entry = objects
            .get(&child)
            .ok_or(ObjectError::MissingChild { group, child })?;
        let missing = ObjectError::GroupChildHasNoGeometry { group, child };
        let bounds = if let SlideObject::Connector(connector) = entry {
            let (Some(start), Some(end)) = (connector.start, connector.end) else {
                return Err(missing);
            };
            let endpoint = |anchor| {
                let p = anchor_in_frame(objects, parents, child, anchor, Some(group))?;
                Bounds::new(p.x, p.y, 0, 0).map_err(geometry)
            };
            Bounds::union(&endpoint(start)?, &endpoint(end)?).map_err(geometry)?
        } else {
            entry.bounds().ok_or(missing)?
        };
        union = Some(match union {
            None => bounds,
            Some(current) => Bounds::union(&current, &bounds).map_err(geometry)?,
        });
    }
    union.ok_or(ObjectError::EmptyGroup(group))
}

// A group's box can also depend on a group outside its subtree through
// an attached endpoint. Evaluate those boxes first and reject circular
// geometry (including a connector attached to its own enclosing group).
fn group_order(
    objects: &BTreeMap<ObjectId, SlideObject>,
    parents: &BTreeMap<ObjectId, ObjectId>,
) -> Result<Vec<ObjectId>, ObjectError> {
    let mut dependents: BTreeMap<ObjectId, Vec<ObjectId>> = BTreeMap::new();
    let mut pending = BTreeMap::new();
    let mut ready = Vec::new();
    for (&id, entry) in objects {
        let SlideObject::Group(group) = entry else {
            continue;
        };
        let mut dependencies = BTreeSet::new();
        for child in &group.children {
            match objects.get(child) {
                Some(SlideObject::Group(_)) => {
                    dependencies.insert(*child);
                }
                Some(SlideObject::Connector(link)) => {
                    for anchor in [link.start, link.end].into_iter().flatten() {
                        let ConnectorAnchor::Object { object, .. } = anchor else {
                            continue;
                        };
                        if matches!(objects.get(&object), Some(SlideObject::Group(_))) {
                            dependencies.insert(object);
                        }
                        for parent in target_parents(parents, object, Some(id)) {
                            if matches!(objects.get(&parent), Some(SlideObject::Group(g))
                                if g.transform != GroupTransform::default())
                            {
                                dependencies.insert(parent);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if dependencies.is_empty() {
            ready.push(id);
        } else {
            pending.insert(id, dependencies.len());
            for dependency in dependencies {
                dependents.entry(dependency).or_default().push(id);
            }
        }
    }
    let mut order = Vec::new();
    while let Some(id) = ready.pop() {
        order.push(id);
        for group in dependents.remove(&id).unwrap_or_default() {
            if let Some(count) = pending.get_mut(&group) {
                *count -= 1;
                if *count == 0 {
                    pending.remove(&group);
                    ready.push(group);
                }
            }
        }
    }
    if let Some((&id, _)) = pending.first_key_value() {
        return Err(ObjectError::GroupCycle(id));
    }
    Ok(order)
}

fn refresh_group_bounds(registry: &mut ObjectRegistry) -> Result<(), ObjectError> {
    let parents = build_parent_map(&registry.objects);
    for id in group_order(&registry.objects, &parents)? {
        let Some(SlideObject::Group(group)) = registry.objects.get(&id) else {
            return Err(ObjectError::NotAGroup(id));
        };
        let bounds = group_bounds(&registry.objects, &parents, id, &group.children)?;
        if let Some(SlideObject::Group(group)) = registry.objects.get_mut(&id) {
            group.bounds = bounds;
        }
    }
    Ok(())
}

fn validate_anchor(
    registry: &ObjectRegistry,
    parents: &BTreeMap<ObjectId, ObjectId>,
    connector: ObjectId,
    anchor: ConnectorAnchor,
) -> Result<(), ObjectError> {
    if let ConnectorAnchor::Object { object, .. } = anchor {
        if object == connector {
            return Err(ObjectError::SelfAnchor { connector });
        }
        if !registry.objects.contains_key(&object) {
            return Err(ObjectError::CrossSlideAnchor {
                connector,
                expected_slide: registry.slide,
                actual_slide: None,
                target: object,
            });
        }
        anchor_in_frame(&registry.objects, parents, connector, anchor, None)?;
    }
    Ok(())
}

fn validate_visit(
    registry: &ObjectRegistry,
    id: ObjectId,
    parent_group_depth: usize,
    state: &mut BTreeMap<ObjectId, u8>,
) -> Result<(), ObjectError> {
    match state.get(&id).copied() {
        Some(1) => return Err(ObjectError::GroupCycle(id)),
        Some(2) => return Err(ObjectError::MultipleParents { child: id }),
        _ => {}
    }
    state.insert(id, 1);
    let object = registry
        .objects
        .get(&id)
        .ok_or(ObjectError::UnknownObject {
            slide: registry.slide,
            object: id,
        })?;
    if let SlideObject::Group(group) = object {
        let depth = parent_group_depth
            .checked_add(1)
            .ok_or(ObjectError::GroupDepthExceeded {
                limit: MAX_GROUP_DEPTH,
            })?;
        if depth > MAX_GROUP_DEPTH {
            return Err(ObjectError::GroupDepthExceeded {
                limit: MAX_GROUP_DEPTH,
            });
        }
        for child in &group.children {
            validate_visit(registry, *child, depth, state)?;
        }
    }
    state.insert(id, 2);
    Ok(())
}

/// Deterministic structural validation for one slide's object registry.
///
/// Proves unique object ids matching stored keys, unique z-order and reading
/// order, valid per-type payloads, non-empty in-bounds group hierarchy with
/// exact union bounds, no cycles or duplicate parents, no orphaned children,
/// no dangling/self/cross-slide connector anchors and the nesting-depth limit.
pub fn validate_slide_objects(registry: &ObjectRegistry) -> Result<(), ObjectError> {
    let mut z_orders = BTreeMap::new();
    let mut reading_orders = BTreeMap::new();
    for (&key, object) in &registry.objects {
        if key.0 == 0 {
            return Err(ObjectError::InvalidObjectId(key));
        }
        let meta = object.meta();
        if meta.id != key {
            return Err(ObjectError::IdMismatch {
                key,
                object: meta.id,
            });
        }
        if let Some(bounds) = object.bounds() {
            if bounds.w < 0 || bounds.h < 0 {
                return Err(ObjectError::Geometry {
                    object: Some(key),
                    error: GeometryError::NegativeExtent,
                });
            }
            bounds.right().map_err(|error| ObjectError::Geometry {
                object: Some(key),
                error,
            })?;
            bounds.bottom().map_err(|error| ObjectError::Geometry {
                object: Some(key),
                error,
            })?;
        }
        if z_orders.insert(meta.z_order, key).is_some() {
            return Err(ObjectError::DuplicateZOrder {
                value: meta.z_order,
            });
        }
        if reading_orders.insert(meta.reading_order, key).is_some() {
            return Err(ObjectError::DuplicateReadingOrder {
                value: meta.reading_order,
            });
        }
        let degrees = object.transform().rotation_deg;
        if !(-360..=360).contains(&degrees) {
            return Err(ObjectError::InvalidRotation {
                object: key,
                degrees,
            });
        }
        match object {
            SlideObject::Shape(_) | SlideObject::Group(_) | SlideObject::Connector(_) => {}
            SlideObject::Table(table) => {
                table
                    .validate()
                    .map_err(|error| ObjectError::Table { object: key, error })?;
            }
            SlideObject::Chart(chart) => {
                chart
                    .validate()
                    .map_err(|error| ObjectError::Chart { object: key, error })?;
            }
            SlideObject::Formula(formula) => {
                formula
                    .validate()
                    .map_err(|error| ObjectError::Formula { object: key, error })?;
            }
            SlideObject::UnsupportedEmbedded(embedded) => {
                if embedded.prog_id.is_empty() {
                    return Err(ObjectError::InvalidUnsupportedEmbedded {
                        object: key,
                        detail: "prog_id is empty".to_owned(),
                    });
                }
                if embedded.content_type.is_empty() {
                    return Err(ObjectError::InvalidUnsupportedEmbedded {
                        object: key,
                        detail: "content_type is empty".to_owned(),
                    });
                }
                if embedded.reason.is_empty() {
                    return Err(ObjectError::InvalidUnsupportedEmbedded {
                        object: key,
                        detail: "reason is empty".to_owned(),
                    });
                }
            }
        }
    }
    let mut parents: BTreeMap<ObjectId, ObjectId> = BTreeMap::new();
    for (&group_id, object) in &registry.objects {
        if let SlideObject::Group(group) = object {
            if group.children.is_empty() {
                return Err(ObjectError::EmptyGroup(group_id));
            }
            let mut seen_children = BTreeSet::new();
            for &child in &group.children {
                if child == group_id {
                    return Err(ObjectError::GroupCycle(group_id));
                }
                if !seen_children.insert(child) {
                    return Err(ObjectError::DuplicateChild {
                        group: group_id,
                        child,
                    });
                }
                if !registry.objects.contains_key(&child) {
                    return Err(ObjectError::MissingChild {
                        group: group_id,
                        child,
                    });
                }
                if parents.insert(child, group_id).is_some() {
                    return Err(ObjectError::MultipleParents { child });
                }
            }
        }
    }
    for &root in &registry.roots {
        if !registry.objects.contains_key(&root) {
            return Err(ObjectError::MissingRoot(root));
        }
        if parents.contains_key(&root) {
            return Err(ObjectError::MultipleParents { child: root });
        }
    }
    let mut state: BTreeMap<ObjectId, u8> = BTreeMap::new();
    let roots: Vec<ObjectId> = registry.roots.iter().copied().collect();
    for root in roots {
        validate_visit(registry, root, 0, &mut state)?;
    }
    for (&id, entry) in &registry.objects {
        if state.get(&id).copied() != Some(2) {
            return Err(ObjectError::OrphanedChild(id));
        }
        if let SlideObject::Connector(connector) = entry {
            for anchor in [connector.start, connector.end].into_iter().flatten() {
                validate_anchor(registry, &parents, id, anchor)?;
            }
        }
    }
    for id in group_order(&registry.objects, &parents)? {
        let Some(SlideObject::Group(group)) = registry.objects.get(&id) else {
            return Err(ObjectError::NotAGroup(id));
        };
        if group_bounds(&registry.objects, &parents, id, &group.children)? != group.bounds {
            return Err(ObjectError::GroupBoundsMismatch { group: id });
        }
    }
    Ok(())
}

#[cfg(test)]
mod geometry_tests {
    use super::*;

    const SLIDE: SlideId = SlideId(256);

    fn shape(
        reg: &mut ObjectRegistry,
        bounds: Bounds,
        angle: i32,
    ) -> Result<ObjectId, ObjectError> {
        let shape = ShapeObject::new(
            reg.mint_meta("Shape")?,
            ShapeGeometry::Custom("arrow".into()),
            bounds,
            ShapeFill::None,
            "",
        )
        .with_rotation(angle);
        reg.insert_object(SlideObject::Shape(shape))
    }

    fn connector(reg: &mut ObjectRegistry) -> Result<ObjectId, ObjectError> {
        let link = ConnectorObject::new(reg.mint_meta("Link")?, ConnectorRouting::Straight);
        reg.insert_object(SlideObject::Connector(link))
    }

    fn square(x: i64) -> Bounds {
        Bounds {
            x,
            y: 0,
            w: 100,
            h: 100,
        }
    }

    #[test]
    fn copy_and_delete_detach_at_rotated_sites() -> Result<(), ObjectError> {
        for (angle, point) in [
            (90, Point::new(100, 50)),
            (-90, Point::new(0, 50)),
            (45, Point::new(85, 15)),
        ] {
            let mut reg = ObjectRegistry::new(SLIDE);
            let target = shape(&mut reg, square(0), angle)?;
            let link = connector(&mut reg)?;
            reg.connect_objects(
                link,
                ConnectorEndpoint::object(SLIDE, target, 0),
                ConnectorEndpoint::free(Point::new(200, 0)),
            )?;
            let mut copy = ObjectRegistry::new(SlideId(257));
            let report = reg.copy_selection_to(&[link], &mut copy)?;
            assert_eq!(report.diagnostics[0].detached_to, point);
            assert!(
                matches!(copy.get(report.id_map[&link]), Some(SlideObject::Connector(c))
                if c.start == Some(ConnectorAnchor::Free(point)))
            );
            assert_eq!(
                reg.remove_object(target)?.detached_anchors[0].detached_to,
                point
            );
            assert!(matches!(reg.get(link), Some(SlideObject::Connector(c))
                if c.start == Some(ConnectorAnchor::Free(point))));
        }
        Ok(())
    }

    #[test]
    fn diagram_moves_and_copies_with_attached_and_free_ends() -> Result<(), ObjectError> {
        let mut reg = ObjectRegistry::new(SLIDE);
        let a = shape(&mut reg, square(0), 0)?;
        let b = shape(&mut reg, square(200), 0)?;
        let link = connector(&mut reg)?;
        assert_eq!(
            reg.group_objects(&[a, link]),
            Err(ObjectError::ObjectHasNoGeometry(link))
        );
        reg.connect_objects(
            link,
            ConnectorEndpoint::object(SLIDE, a, 1),
            ConnectorEndpoint::object(SLIDE, b, 3),
        )?;
        let group = reg.group_objects(&[a, link, b])?;
        reg.move_by(group, 20, -10)?;
        assert_eq!(
            reg.get(group).and_then(SlideObject::bounds),
            Some(Bounds {
                x: 20,
                y: -10,
                w: 300,
                h: 100
            })
        );
        let mut copy = ObjectRegistry::new(SlideId(257));
        let report = reg.copy_selection_to(&[group], &mut copy)?;
        assert!(report.diagnostics.is_empty());
        assert!(
            matches!(copy.get(report.id_map[&link]), Some(SlideObject::Connector(c))
            if c.start == Some(ConnectorAnchor::Object { object: report.id_map[&a], site_index: 1 })
            && c.end == Some(ConnectorAnchor::Object { object: report.id_map[&b], site_index: 3 }))
        );
        let detached = reg.copy_selection_to(&[link], &mut copy)?;
        assert_eq!(detached.diagnostics[0].detached_to, Point::new(120, 40));
        assert_eq!(detached.diagnostics[1].detached_to, Point::new(220, 40));

        reg.connect_objects(
            link,
            ConnectorEndpoint::object(SLIDE, a, 1),
            ConnectorEndpoint::free(Point::new(400, 110)),
        )?;
        reg.move_by(group, -20, 10)?;
        assert_eq!(
            reg.get(group).and_then(SlideObject::bounds),
            Some(Bounds {
                x: 0,
                y: 0,
                w: 380,
                h: 120
            })
        );
        assert!(matches!(reg.get(link), Some(SlideObject::Connector(c))
            if c.end == Some(ConnectorAnchor::Free(Point::new(380, 120)))));
        let before = reg.clone();
        assert_eq!(
            reg.connect_objects(
                link,
                ConnectorEndpoint::object(SLIDE, group, 0),
                ConnectorEndpoint::free(Point::default()),
            ),
            Err(ObjectError::GroupCycle(group))
        );
        assert_eq!(reg, before);
        reg.ungroup_object(group)?;
        reg.validate()
    }

    #[test]
    fn external_target_updates_connector_group_and_ancestors() -> Result<(), ObjectError> {
        let mut reg = ObjectRegistry::new(SLIDE);
        let a = shape(&mut reg, square(0), 0)?;
        let target = reg.group_objects(&[a])?;
        let link = connector(&mut reg)?;
        reg.connect_objects(
            link,
            ConnectorEndpoint::object(SLIDE, target, 1),
            ConnectorEndpoint::free(Point::default()),
        )?;
        let inner = reg.group_objects(&[link])?;
        let outer = reg.group_objects(&[inner])?;
        reg.move_by(a, 200, 0)?;
        let expected = Some(Bounds {
            x: 0,
            y: 0,
            w: 300,
            h: 50,
        });
        assert_eq!(reg.get(outer).and_then(SlideObject::bounds), expected);
        reg.remove_object(target)?;
        assert_eq!(reg.get(inner).and_then(SlideObject::bounds), expected);
        reg.validate()
    }

    #[test]
    fn ungroup_mirrors_children_and_preserves_sites() -> Result<(), ObjectError> {
        let mut reg = ObjectRegistry::new(SLIDE);
        let a = shape(&mut reg, square(0), 90)?;
        let b = shape(
            &mut reg,
            Bounds {
                x: 260,
                y: 0,
                w: 40,
                h: 60,
            },
            0,
        )?;
        let meta = reg.mint_meta("Flipped")?;
        let group = reg.insert_object(SlideObject::Group(GroupObject {
            meta,
            bounds: Bounds {
                x: 0,
                y: 0,
                w: 300,
                h: 100,
            },
            children: vec![a, b],
            transform: GroupTransform {
                flip_horizontal: true,
                ..GroupTransform::default()
            },
        }))?;
        let link = connector(&mut reg)?;
        reg.connect_objects(
            link,
            ConnectorEndpoint::object(SLIDE, a, 0),
            ConnectorEndpoint::object(SLIDE, group, 1),
        )?;
        let mut copy = ObjectRegistry::new(SlideId(257));
        let before = reg.copy_selection_to(&[link], &mut copy)?;
        assert_eq!(before.diagnostics[0].detached_to, Point::new(200, 50));
        let report = reg.ungroup_object(group)?;
        assert_eq!(report.detached_anchors[0].detached_to, Point::new(0, 50));
        assert_eq!(reg.get(a).and_then(SlideObject::bounds), Some(square(200)));
        assert_eq!(
            reg.get(b).and_then(SlideObject::bounds),
            Some(Bounds {
                x: 0,
                y: 0,
                w: 40,
                h: 60
            })
        );
        assert!(matches!(reg.get(a), Some(SlideObject::Shape(s)) if s.rotation_deg == -90));
        assert!(reg
            .get(b)
            .is_some_and(|child| child.transform().flip_horizontal));
        let after = reg.copy_selection_to(&[link], &mut copy)?;
        assert_eq!(
            after.diagnostics[0].detached_to,
            before.diagnostics[0].detached_to
        );
        Ok(())
    }

    #[test]
    fn nested_rotation_is_composed_once_and_moves_free_ends() -> Result<(), ObjectError> {
        let mut reg = ObjectRegistry::new(SLIDE);
        let a = shape(&mut reg, square(0), 30)?;
        let inner = reg.group_objects(&[a])?;
        let link = connector(&mut reg)?;
        reg.connect_objects(
            link,
            ConnectorEndpoint::object(SLIDE, a, 1),
            ConnectorEndpoint::free(Point::new(300, 50)),
        )?;
        let outer = reg.group_objects(&[inner, link])?;
        if let Some(SlideObject::Group(group)) = reg.get_mut(outer) {
            group.transform.rotation_deg = 90;
        }
        reg.ungroup_object(outer)?;
        assert!(matches!(reg.get(inner), Some(SlideObject::Group(g))
            if g.transform.rotation_deg == 90));
        assert!(matches!(reg.get(link), Some(SlideObject::Connector(c))
            if c.end == Some(ConnectorAnchor::Free(Point::new(150, 200)))));
        reg.ungroup_object(inner)?;
        let expected = Bounds {
            y: -100,
            ..square(100)
        };
        assert!(matches!(reg.get(a), Some(SlideObject::Shape(s))
            if s.rotation_deg == 120 && s.bounds == expected));
        reg.validate()
    }

    #[test]
    fn ungroup_overflow_rolls_back_every_child() -> Result<(), ObjectError> {
        let mut reg = ObjectRegistry::new(SLIDE);
        let a = shape(&mut reg, square(i64::MAX - 100), 0)?;
        let b = shape(
            &mut reg,
            Bounds {
                y: 400,
                ..square(i64::MAX - 100)
            },
            0,
        )?;
        let group = reg.group_objects(&[a, b])?;
        if let Some(SlideObject::Group(g)) = reg.get_mut(group) {
            g.transform.rotation_deg = -90;
        }
        let before = reg.clone();
        assert_eq!(
            reg.ungroup_object(group),
            Err(ObjectError::Geometry {
                object: Some(b),
                error: GeometryError::Overflow,
            })
        );
        assert_eq!(reg, before);
        Ok(())
    }
}
