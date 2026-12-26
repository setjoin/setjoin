//! B15. Inert DOCX inventory and transactional edits to existing XML values.
//! Nothing here opens a path, resolves a URI, runs a field or loads a payload.
//! Saved copies still contain untrusted content. They are not sanitized files.

mod inventory;
mod parts;

use std::collections::BTreeMap;
use std::ops::Range;

use crate::{model, save, Limits, OpenError, SaveError};

pub const MAX_OBJECTS: usize = 4096;
pub const MAX_VALUE_BYTES: usize = 16 * 1024;
const MAX_EDITS: usize = 256;
const MAX_VALUES: usize = 16384;
const MAX_DEPTH: usize = 64;

/// A document-local preorder index. Stable across all supported edits.
/// Never use an ID from a different document or after structural changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObjectId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    ShapeGroup,
    Shape,
    TextBox,
    EquationParagraph,
    Equation,
    EmbeddedObject,
    Ole,
    ActiveX,
    Field,
    Chart,
    Picture,
    ExternalRelationship,
    Macro,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Editability {
    Editable,
    PreservedReadOnly,
    NativeOnly,
}

/// What can be edited, or why the item is locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    ShapeName,
    TextRuns,
    MathRuns,
    EditableChildren,
    UnsupportedStructure,
    ProtectedContext,
    OtherStory,
    EmbeddedContent,
    Ole,
    ActiveX,
    Dde,
    FieldInstruction,
    LinkedResource,
    MissingRelationship,
    Macro,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    Inline,
    Floating,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Position {
    pub relative_to: Option<String>,
    pub offset_emu: Option<i64>,
    pub alignment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrawingAnchor {
    pub placement: Placement,
    pub anchor_id: Option<String>,
    pub doc_pr_id: Option<String>,
    pub horizontal: Option<Position>,
    pub vertical: Option<Position>,
    pub extent_emu: Option<(u64, u64)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Anchor {
    /// Zero-based paragraph ordinal within the part, including nested paragraphs.
    pub paragraph: Option<usize>,
    pub paragraph_id: Option<String>,
    pub drawing: Option<DrawingAnchor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub id: ObjectId,
    pub part: String,
    pub native_id: Option<String>,
    pub relationship_id: Option<String>,
    pub parent: Option<ObjectId>,
    pub children: Vec<ObjectId>,
    pub anchor: Anchor,
    pub kind: ObjectKind,
    pub editability: Editability,
    pub reason: Reason,
    /// Editable name or text leaves in source order. For EditableChildren
    /// follow the child IDs to the actual edit targets.
    pub values: Vec<String>,
}

impl Object {
    fn new(part: &str, kind: ObjectKind, editability: Editability, reason: Reason) -> Self {
        Self {
            id: ObjectId(0),
            part: part.to_owned(),
            native_id: None,
            relationship_id: None,
            parent: None,
            children: Vec::new(),
            anchor: Anchor::default(),
            kind,
            editability,
            reason,
            values: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectError {
    Open(OpenError),
    Save(SaveError),
    Invalid(&'static str),
    Limit(&'static str),
    Unknown(ObjectId),
    Locked(ObjectId, Reason),
    InvalidValue(ObjectId),
    VerificationFailed,
}

impl std::fmt::Display for ObjectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open(e) => e.fmt(f),
            Self::Save(e) => e.fmt(f),
            Self::Invalid(s) => write!(f, "invalid object document: {s}"),
            Self::Limit(s) => write!(f, "object limit exceeded: {s}"),
            Self::Unknown(id) => write!(f, "unknown object {id:?}"),
            Self::Locked(id, reason) => write!(f, "object {id:?} locked: {reason:?}"),
            Self::InvalidValue(id) => write!(f, "invalid value or slot for {id:?}"),
            Self::VerificationFailed => f.write_str("object verification failed"),
        }
    }
}

impl std::error::Error for ObjectError {}

type Result<T> = std::result::Result<T, ObjectError>;
use ObjectError::{Invalid, Limit};

#[derive(Debug, Clone, Copy)]
pub struct ObjectEdit<'a> {
    pub id: ObjectId,
    /// Index into Object::values.
    pub slot: usize,
    pub value: &'a str,
}

#[derive(Default)]
struct Inventory {
    objects: Vec<Object>,
    slots: BTreeMap<(ObjectId, usize), Range<usize>>,
}

impl Inventory {
    fn push(&mut self, mut object: Object) -> Result<ObjectId> {
        if self.objects.len() >= MAX_OBJECTS {
            return Err(Limit("objects"));
        }
        let id = ObjectId(self.objects.len());
        object.id = id;
        if let Some(parent) = object.parent {
            self.objects[parent.0].children.push(id);
        }
        self.objects.push(object);
        Ok(id)
    }
}

/// Every committed state is an already verified DOCX copy.
pub struct ObjectDocument {
    bytes: Vec<u8>,
    xml: String,
    inventory: Inventory,
}

impl ObjectDocument {
    pub fn open(bytes: &[u8]) -> Result<Self> {
        let (xml, inventory) = parts::read(bytes)?;
        Ok(Self {
            bytes: bytes.to_vec(),
            xml,
            inventory,
        })
    }

    pub fn objects(&self) -> &[Object] {
        &self.inventory.objects
    }

    /// Exact input until the first successful edit. Other parts are raw-copied.
    pub fn save(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Replace up to 256 distinct slots atomically. Values must be nonempty,
    /// single-line XML strings without leading or trailing whitespace.
    pub fn apply(&mut self, edits: &[ObjectEdit<'_>]) -> Result<()> {
        if edits.is_empty() {
            return Ok(());
        }
        if edits.len() > MAX_EDITS {
            return Err(Limit("edits"));
        }

        let mut expected = self.objects().to_vec();
        let mut patches = BTreeMap::new();
        for &ObjectEdit { id, slot, value } in edits {
            let object = expected.get_mut(id.0).ok_or(ObjectError::Unknown(id))?;
            if object.editability != Editability::Editable {
                return Err(ObjectError::Locked(id, object.reason));
            }
            let range = self
                .inventory
                .slots
                .get(&(id, slot))
                .ok_or(ObjectError::InvalidValue(id))?;
            if value.len() > MAX_VALUE_BYTES || !model::is_attr_safe(value) {
                return Err(ObjectError::InvalidValue(id));
            }
            let mut escaped = String::new();
            if object.reason == Reason::ShapeName {
                model::push_escaped_attr(&mut escaped, value);
            } else {
                model::push_escaped_text(&mut escaped, value);
            }
            if patches.insert(range.start, (range.end, escaped)).is_some() {
                return Err(Invalid("duplicate edit"));
            }
            object.values[slot] = value.to_owned();
        }

        let mut xml = String::new();
        let mut cursor = 0;
        for (start, (end, replacement)) in patches {
            xml.push_str(
                self.xml
                    .get(cursor..start)
                    .ok_or(Invalid("overlapping edits"))?,
            );
            xml.push_str(&replacement);
            cursor = end;
        }
        xml.push_str(&self.xml[cursor..]);
        let limits = Limits::default();
        if xml.len() > limits.max_document_xml_bytes {
            return Err(Limit("document XML"));
        }
        let bytes = save::rewrite_package(&self.bytes, xml.as_bytes(), &limits)
            .map_err(ObjectError::Save)?;
        let (reopened, inventory) = parts::read(&bytes)?;
        if reopened != xml || inventory.objects != expected {
            return Err(ObjectError::VerificationFailed);
        }
        *self = Self {
            bytes,
            xml,
            inventory,
        };
        Ok(())
    }
}
