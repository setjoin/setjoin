//! B06 domain model for an ordered list of captioned objects. The host supplies
//! chapter numbers and layout. Word field and package I/O live in office-docx.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

pub use setjoin_office_docx::captions::{
    MAX_CAPTIONS as MAX_NODES, MAX_CAPTION_BYTES, MAX_REFERENCES,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObjectId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RefId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Label {
    Figure,
    Table,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub id: ObjectId,
    pub label: Label,
    /// None selects the document-wide sequence for this label.
    pub chapter: Option<u32>,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Display {
    LabelAndNumber,
    CaptionText,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reference {
    pub target: ObjectId,
    pub display: Display,
}

/// Persist these fields together. Deleted objects can still be referenced, so
/// the allocation counters must survive even when the last node is removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub nodes: Vec<Node>,
    pub references: BTreeMap<RefId, Reference>,
    pub last_object_id: u64,
    pub last_ref_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NodeLimit,
    ReferenceLimit,
    InvalidPosition,
    InvalidChapter,
    InvalidText,
    InvalidPage,
    InvalidId,
    IdExhausted,
    UnknownObject,
    UnknownReference,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolved<'a> {
    pub target: ObjectId,
    pub display_text: &'a str,
    pub page: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferenceState<'a> {
    Resolved(Resolved<'a>),
    BrokenLink { target: ObjectId },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verification {
    pub target_matches: bool,
    pub display_matches: bool,
    /// None means layout is unavailable. Two missing pages never verify.
    pub page_matches: Option<bool>,
}

impl Resolved<'_> {
    /// Compare each observed field against the original binding, even when
    /// the observed target points at another object with identical prose.
    pub fn verify(&self, observed: Resolved<'_>) -> Verification {
        Verification {
            target_matches: self.target == observed.target,
            display_matches: self.display_text == observed.display_text,
            page_matches: self.page.map(|page| observed.page == Some(page)),
        }
    }
}

struct Caption {
    position: usize,
    number: String,
    page: Option<u32>,
}

#[derive(Default)]
pub struct CaptionEngine {
    snapshot: Snapshot,
    captions: BTreeMap<ObjectId, Caption>,
}

fn validate(chapter: Option<u32>, text: &str) -> Result<(), Error> {
    if chapter == Some(0) {
        return Err(Error::InvalidChapter);
    }
    if text.len() > MAX_CAPTION_BYTES || text.chars().any(char::is_control) {
        return Err(Error::InvalidText);
    }
    Ok(())
}

impl CaptionEngine {
    pub fn save(&self) -> Snapshot {
        self.snapshot.clone()
    }

    /// Rebuild derived fields from document order. A missing target within
    /// the allocated range represents a deletion, including after reload.
    pub fn reload(snapshot: Snapshot) -> Result<Self, Error> {
        if snapshot.nodes.len() > MAX_NODES {
            return Err(Error::NodeLimit);
        }
        if snapshot.references.len() > MAX_REFERENCES {
            return Err(Error::ReferenceLimit);
        }
        let valid_target = |id: ObjectId| (1..=snapshot.last_object_id).contains(&id.0);
        for node in &snapshot.nodes {
            if !valid_target(node.id) {
                return Err(Error::InvalidId);
            }
            validate(node.chapter, &node.text)?;
        }
        for (id, reference) in &snapshot.references {
            if !(1..=snapshot.last_ref_id).contains(&id.0) || !valid_target(reference.target) {
                return Err(Error::InvalidId);
            }
        }
        let mut engine = Self {
            snapshot,
            ..Self::default()
        };
        engine.renumber();
        if engine.captions.len() != engine.snapshot.nodes.len() {
            return Err(Error::InvalidId);
        }
        Ok(engine)
    }

    // Every structural edit invalidates layout, including pages of objects
    // whose sequence number happened to stay the same.
    fn renumber(&mut self) {
        self.captions.clear();
        let mut counts = BTreeMap::new();
        for (position, node) in self.snapshot.nodes.iter().enumerate() {
            let count = counts.entry((node.label, node.chapter)).or_insert(0usize);
            *count += 1; // At most MAX_NODES.
            let label = match node.label {
                Label::Figure => "Figure",
                Label::Table => "Table",
            };
            let number = match node.chapter {
                Some(chapter) => format!("{label} {chapter}-{count}"),
                None => format!("{label} {count}"),
            };
            self.captions.insert(
                node.id,
                Caption {
                    position,
                    number,
                    page: None,
                },
            );
        }
    }

    pub fn nodes(&self) -> &[Node] {
        &self.snapshot.nodes
    }

    /// Includes every binding, even when its object has been deleted.
    pub fn references(&self) -> &BTreeMap<RefId, Reference> {
        &self.snapshot.references
    }

    pub fn caption(&self, id: ObjectId) -> Option<&str> {
        self.captions.get(&id).map(|c| c.number.as_str())
    }

    /// Insert before a zero-based position, allowing append at nodes().len().
    pub fn insert(
        &mut self,
        position: usize,
        label: Label,
        chapter: Option<u32>,
        text: &str,
    ) -> Result<ObjectId, Error> {
        if self.nodes().len() >= MAX_NODES {
            return Err(Error::NodeLimit);
        }
        if position > self.nodes().len() {
            return Err(Error::InvalidPosition);
        }
        validate(chapter, text)?;
        let id = ObjectId(
            self.snapshot
                .last_object_id
                .checked_add(1)
                .ok_or(Error::IdExhausted)?,
        );
        self.snapshot.nodes.insert(
            position,
            Node {
                id,
                label,
                chapter,
                text: text.into(),
            },
        );
        self.snapshot.last_object_id = id.0;
        self.renumber();
        Ok(id)
    }

    fn position(&self, id: ObjectId) -> Result<usize, Error> {
        self.captions
            .get(&id)
            .map(|c| c.position)
            .ok_or(Error::UnknownObject)
    }

    /// The destination is the final zero-based index after the move.
    pub fn move_object(
        &mut self,
        id: ObjectId,
        destination: usize,
        chapter: Option<u32>,
    ) -> Result<(), Error> {
        let source = self.position(id)?;
        if destination >= self.nodes().len() {
            return Err(Error::InvalidPosition);
        }
        if chapter == Some(0) {
            return Err(Error::InvalidChapter);
        }
        let mut node = self.snapshot.nodes.remove(source);
        node.chapter = chapter;
        self.snapshot.nodes.insert(destination, node);
        self.renumber();
        Ok(())
    }

    pub fn delete(&mut self, id: ObjectId) -> Result<(), Error> {
        let position = self.position(id)?;
        self.snapshot.nodes.remove(position);
        self.renumber();
        Ok(())
    }

    pub fn set_page(&mut self, id: ObjectId, page: u32) -> Result<(), Error> {
        if page == 0 {
            return Err(Error::InvalidPage);
        }
        self.captions.get_mut(&id).ok_or(Error::UnknownObject)?.page = Some(page);
        Ok(())
    }

    pub fn add_reference(&mut self, target: ObjectId, display: Display) -> Result<RefId, Error> {
        if self.references().len() >= MAX_REFERENCES {
            return Err(Error::ReferenceLimit);
        }
        self.position(target)?;
        let id = RefId(
            self.snapshot
                .last_ref_id
                .checked_add(1)
                .ok_or(Error::IdExhausted)?,
        );
        self.snapshot
            .references
            .insert(id, Reference { target, display });
        self.snapshot.last_ref_id = id.0;
        Ok(id)
    }

    pub fn resolve(&self, id: RefId) -> Result<ReferenceState<'_>, Error> {
        let reference = self.references().get(&id).ok_or(Error::UnknownReference)?;
        let target = reference.target;
        let Some(caption) = self.captions.get(&target) else {
            return Ok(ReferenceState::BrokenLink { target });
        };
        let display_text = match reference.display {
            Display::LabelAndNumber => caption.number.as_str(),
            Display::CaptionText => {
                &self
                    .nodes()
                    .get(caption.position)
                    .ok_or(Error::UnknownObject)?
                    .text
            }
        };
        Ok(ReferenceState::Resolved(Resolved {
            target,
            display_text,
            page: caption.page,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::{Display::*, Label::*, *};

    fn resolved(engine: &CaptionEngine, id: RefId) -> Resolved<'_> {
        let ReferenceState::Resolved(value) = engine.resolve(id).unwrap() else {
            panic!("expected live reference");
        };
        value
    }

    #[test]
    fn sequence_is_by_label_and_chapter_in_document_order() {
        let mut doc = CaptionEngine::default();
        let a = doc.insert(0, Figure, Some(3), "A").unwrap();
        let table = doc.insert(1, Table, Some(3), "Totals").unwrap();
        let b = doc.insert(2, Figure, Some(3), "B").unwrap();
        let c = doc.insert(3, Figure, Some(4), "C").unwrap();
        let field = doc.add_reference(b, LabelAndNumber).unwrap();
        assert_eq!(resolved(&doc, field).display_text, "Figure 3-2");
        let first = doc.insert(0, Figure, Some(3), "First").unwrap();
        assert_eq!(doc.caption(first), Some("Figure 3-1"));
        assert_eq!(doc.caption(a), Some("Figure 3-2"));
        assert_eq!(doc.caption(table), Some("Table 3-1"));
        assert_eq!(resolved(&doc, field).display_text, "Figure 3-3");
        assert_eq!(doc.caption(c), Some("Figure 4-1"));

        doc.move_object(b, 0, Some(3)).unwrap();
        assert_eq!(resolved(&doc, field).display_text, "Figure 3-1");
        assert_eq!(doc.caption(a), Some("Figure 3-3"));
        doc.move_object(b, 4, Some(4)).unwrap();
        assert_eq!(doc.caption(a), Some("Figure 3-2"));
        assert_eq!(resolved(&doc, field).display_text, "Figure 4-2");
        doc.delete(c).unwrap();
        assert_eq!(resolved(&doc, field).display_text, "Figure 4-1");
        assert_eq!(resolved(&doc, field).target, b);
    }

    #[test]
    fn verifies_target_text_and_layout_independently() {
        let mut doc = CaptionEngine::default();
        let a = doc.insert(0, Table, None, "Same").unwrap();
        let b = doc.insert(1, Table, None, "Same").unwrap();
        let field = doc.add_reference(a, CaptionText).unwrap();
        let before = resolved(&doc, field);
        assert_eq!(before.verify(before).page_matches, None);
        doc.set_page(a, 7).unwrap();
        doc.set_page(b, 7).unwrap();
        let expected = resolved(&doc, field);
        let observed = Resolved {
            target: a,
            display_text: "Same",
            page: Some(7),
        };
        let pass = Verification {
            target_matches: true,
            display_matches: true,
            page_matches: Some(true),
        };
        assert_eq!(expected.verify(observed), pass);
        assert_eq!(
            expected.verify(Resolved {
                target: b,
                ..observed
            }),
            Verification {
                target_matches: false,
                ..pass
            }
        );
        assert_eq!(
            expected.verify(Resolved {
                display_text: "stale",
                ..observed
            }),
            Verification {
                display_matches: false,
                ..pass
            }
        );
        for page in [Some(8), None] {
            assert_eq!(
                expected.verify(Resolved { page, ..observed }),
                Verification {
                    page_matches: Some(false),
                    ..pass
                }
            );
        }
        assert_eq!(doc.set_page(a, 0), Err(Error::InvalidPage));
        assert_eq!(resolved(&doc, field).page, Some(7));
        doc.move_object(b, 0, None).unwrap();
        assert_eq!(resolved(&doc, field).page, None);
    }

    #[test]
    fn stable_ids_survive_reload_and_number_reuse_never_repairs_a_link() {
        let mut doc = CaptionEngine::default();
        let target = doc.insert(0, Figure, None, "Map").unwrap();
        let number = doc.add_reference(target, LabelAndNumber).unwrap();
        let text = doc.add_reference(target, CaptionText).unwrap();
        let duplicate = doc.add_reference(target, CaptionText).unwrap();
        assert_ne!(duplicate, text);
        doc.set_page(target, 10).unwrap();
        let snapshot = doc.save();
        let mut doc = CaptionEngine::reload(snapshot.clone()).unwrap();
        assert_eq!(doc.save(), snapshot);
        assert_eq!(resolved(&doc, number).display_text, "Figure 1");
        assert_eq!(resolved(&doc, text).display_text, "Map");
        assert_eq!(resolved(&doc, text).page, None);

        doc.delete(target).unwrap();
        assert_eq!(doc.references().len(), 3);
        assert_eq!(
            doc.resolve(number),
            Ok(ReferenceState::BrokenLink { target })
        );
        let mut doc = CaptionEngine::reload(doc.save()).unwrap();
        let replacement = doc.insert(0, Figure, None, "Map").unwrap();
        assert_ne!(target, replacement);
        let live = doc.add_reference(replacement, LabelAndNumber).unwrap();
        let doc = CaptionEngine::reload(doc.save()).unwrap();
        assert_eq!(resolved(&doc, live).display_text, "Figure 1");
        assert_eq!(resolved(&doc, live).target, replacement);
        for id in [number, text, duplicate] {
            assert_eq!(doc.resolve(id), Ok(ReferenceState::BrokenLink { target }));
        }
        assert_eq!(doc.resolve(RefId(0)), Err(Error::UnknownReference));
    }

    #[test]
    fn invalid_edits_are_atomic_and_invalid_snapshots_are_rejected() {
        let mut doc = CaptionEngine::default();
        let id = doc.insert(0, Table, None, "Data").unwrap();
        let field = doc.add_reference(id, CaptionText).unwrap();
        doc.set_page(id, 5).unwrap();
        let saved = doc.save();
        assert_eq!(doc.insert(2, Table, None, ""), Err(Error::InvalidPosition));
        assert_eq!(
            doc.insert(1, Table, Some(0), ""),
            Err(Error::InvalidChapter)
        );
        let long = "x".repeat(MAX_CAPTION_BYTES + 1);
        assert_eq!(doc.insert(1, Table, None, &long), Err(Error::InvalidText));
        assert_eq!(
            doc.move_object(id, usize::MAX, None),
            Err(Error::InvalidPosition)
        );
        assert_eq!(doc.move_object(id, 0, Some(0)), Err(Error::InvalidChapter));
        assert_eq!(doc.delete(ObjectId(9)), Err(Error::UnknownObject));
        assert_eq!(
            doc.add_reference(ObjectId(9), CaptionText),
            Err(Error::UnknownObject)
        );
        assert_eq!(doc.save(), saved);
        assert_eq!(resolved(&doc, field).page, Some(5));

        let mut duplicate = saved.clone();
        duplicate.nodes.push(saved.nodes[0].clone());
        assert!(matches!(
            CaptionEngine::reload(duplicate),
            Err(Error::InvalidId)
        ));
        let mut dangling = saved.clone();
        dangling.nodes.clear();
        dangling.last_object_id = 0;
        assert!(matches!(
            CaptionEngine::reload(dangling),
            Err(Error::InvalidId)
        ));
        let mut exhausted = CaptionEngine::reload(Snapshot {
            last_object_id: u64::MAX,
            last_ref_id: u64::MAX,
            ..saved
        })
        .unwrap();
        assert_eq!(
            exhausted.insert(0, Figure, None, ""),
            Err(Error::IdExhausted)
        );
        assert_eq!(
            exhausted.add_reference(id, CaptionText),
            Err(Error::IdExhausted)
        );
    }

    #[test]
    fn caps_apply_on_edit_and_reload_including_broken_references() {
        let mut saved = Snapshot {
            nodes: (1..=MAX_NODES as u64)
                .map(|id| Node {
                    id: ObjectId(id),
                    label: Figure,
                    chapter: None,
                    text: String::new(),
                })
                .collect(),
            references: (1..=MAX_REFERENCES as u64)
                .map(|id| {
                    (
                        RefId(id),
                        Reference {
                            target: ObjectId(1),
                            display: LabelAndNumber,
                        },
                    )
                })
                .collect(),
            last_object_id: MAX_NODES as u64,
            last_ref_id: MAX_REFERENCES as u64,
        };
        let mut doc = CaptionEngine::reload(saved.clone()).unwrap();
        assert_eq!(doc.insert(0, Table, None, ""), Err(Error::NodeLimit));
        doc.delete(ObjectId(1)).unwrap();
        assert_eq!(
            doc.add_reference(ObjectId(2), CaptionText),
            Err(Error::ReferenceLimit)
        );
        let mut too_many = saved.clone();
        too_many.nodes.push(saved.nodes[0].clone());
        assert!(matches!(
            CaptionEngine::reload(too_many),
            Err(Error::NodeLimit)
        ));
        saved.references.insert(
            RefId(0),
            Reference {
                target: ObjectId(1),
                display: CaptionText,
            },
        );
        assert!(matches!(
            CaptionEngine::reload(saved),
            Err(Error::ReferenceLimit)
        ));
    }
}
