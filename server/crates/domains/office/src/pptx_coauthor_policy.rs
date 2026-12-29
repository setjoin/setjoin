//! D16 Stage A. The trusted host authenticates actors and owns one in-memory
//! deck per pinned source version. No grant, persistence or PPTX mutation here.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use setjoin_contracts::ids::{ActorId, NodeId, VersionId};
use setjoin_presentation_format::{
    review::{Anchor, ReviewSlide, MAX_SHAPES, MAX_SLIDES, MAX_TEXT_BYTES, MAX_THREADS},
    ObjectId, SlideId, FIRST_OBJECT_ID,
};

pub(crate) const SLIDE_IDS: std::ops::RangeInclusive<u32> = 256..=2_147_483_647;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeckScope {
    pub tenant_id: i64,
    pub deck_id: NodeId,
    pub source_version: VersionId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeckVersion {
    pub scope: DeckScope,
    pub revision: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    WrongScope,
    VersionConflict { current: DeckVersion },
    InvalidSlide,
    InvalidShape,
    InvalidAnchor,
    InvalidComment,
    StaleComment,
    InvalidTransition,
    InvalidRevision,
    RevisionOverflow,
    Limit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShapeRevision {
    pub version: DeckVersion,
    pub slide: SlideId,
    pub object: ObjectId,
    pub slide_revision: u64,
    pub shape_revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShapeSnapshot {
    pub revision: ShapeRevision,
    /// Imported text has no local author.
    pub author: Option<ActorId>,
    pub text: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ShapeEdit {
    pub base: ShapeRevision,
    pub author: ActorId,
    pub text: String,
}

/// The host must retain both branches for explicit review on conflict.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum EditOutcome {
    Applied(ShapeRevision),
    Conflict {
        current: ShapeSnapshot,
        proposed: ShapeEdit,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommentState {
    Open,
    Resolved,
    Reopened,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommentRevision {
    pub id: u32,
    /// Deck version at the last change to this comment.
    pub version: DeckVersion,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Comment {
    pub revision: CommentRevision,
    pub anchor: Anchor,
    pub text: String,
    pub author: ActorId,
    pub state: CommentState,
    pub changed_by: ActorId,
}

struct Shape {
    revision: u64,
    changed_at_deck: u64,
    changed_at_slide: u64,
    author: Option<ActorId>,
    text: String,
}

struct Slide {
    revision: u64,
    shapes: BTreeMap<ObjectId, Shape>,
}

pub struct Deck {
    version: DeckVersion,
    slides: BTreeMap<SlideId, Slide>,
    comments: BTreeMap<u32, Comment>,
}

fn next(revision: u64) -> Result<u64, Error> {
    revision.checked_add(1).ok_or(Error::RevisionOverflow)
}

impl Deck {
    /// Import the qualified text and stable IDs of a fixed slide inventory.
    pub fn new(scope: DeckScope, source: Vec<ReviewSlide>) -> Result<Self, Error> {
        if scope.tenant_id <= 0 {
            return Err(Error::WrongScope);
        }
        if source.is_empty() || source.len() > MAX_SLIDES {
            return Err(Error::InvalidSlide);
        }
        let mut slides = BTreeMap::new();
        for slide in source {
            if !SLIDE_IDS.contains(&slide.id.get()) || slides.contains_key(&slide.id) {
                return Err(Error::InvalidSlide);
            }
            if slide.shapes.len() > MAX_SHAPES {
                return Err(Error::Limit);
            }
            let mut shapes = BTreeMap::new();
            for shape in slide.shapes {
                if shape.id.get() < FIRST_OBJECT_ID || shapes.contains_key(&shape.id) {
                    return Err(Error::InvalidShape);
                }
                if shape.text.len() > MAX_TEXT_BYTES {
                    return Err(Error::Limit);
                }
                shapes.insert(
                    shape.id,
                    Shape {
                        revision: 0,
                        changed_at_deck: 0,
                        changed_at_slide: 0,
                        author: None,
                        text: shape.text,
                    },
                );
            }
            slides.insert(
                slide.id,
                Slide {
                    revision: 0,
                    shapes,
                },
            );
        }
        Ok(Self {
            version: DeckVersion { scope, revision: 0 },
            slides,
            comments: BTreeMap::new(),
        })
    }

    pub fn version(&self, scope: DeckScope) -> Result<DeckVersion, Error> {
        if scope != self.version.scope {
            return Err(Error::WrongScope);
        }
        Ok(self.version)
    }

    /// A whole-deck replacement requires an exact match, including comments.
    pub fn check_version(&self, expected: DeckVersion) -> Result<(), Error> {
        let current = self.version(expected.scope)?;
        if current != expected {
            return Err(Error::VersionConflict { current });
        }
        Ok(())
    }

    pub fn shape(
        &self,
        scope: DeckScope,
        slide: SlideId,
        object: ObjectId,
    ) -> Result<ShapeSnapshot, Error> {
        let version = self.version(scope)?;
        let page = self.slides.get(&slide).ok_or(Error::InvalidSlide)?;
        let shape = page.shapes.get(&object).ok_or(Error::InvalidShape)?;
        Ok(ShapeSnapshot {
            revision: ShapeRevision {
                version,
                slide,
                object,
                slide_revision: page.revision,
                shape_revision: shape.revision,
            },
            author: shape.author,
            text: shape.text.clone(),
        })
    }

    /// A sibling edit may advance both enclosing counters. Only a change to
    /// this shape conflicts, even if the text has since returned to its base.
    pub fn edit_shape(&mut self, edit: ShapeEdit) -> Result<EditOutcome, Error> {
        let base = edit.base;
        let version = self.version(base.version.scope)?;
        if edit.text.len() > MAX_TEXT_BYTES {
            return Err(Error::Limit);
        }
        let slide = self
            .slides
            .get_mut(&base.slide)
            .ok_or(Error::InvalidSlide)?;
        let shape = slide
            .shapes
            .get_mut(&base.object)
            .ok_or(Error::InvalidShape)?;
        if base.version.revision > version.revision
            || base.slide_revision > slide.revision
            || base.shape_revision > shape.revision
            || base.shape_revision > base.slide_revision
            || base.slide_revision > base.version.revision
            || shape.revision - base.shape_revision > slide.revision - base.slide_revision
            || slide.revision - base.slide_revision > version.revision - base.version.revision
        {
            return Err(Error::InvalidRevision);
        }
        if base.shape_revision != shape.revision {
            return Ok(EditOutcome::Conflict {
                current: self.shape(version.scope, base.slide, base.object)?,
                proposed: edit,
            });
        }
        if base.version.revision < shape.changed_at_deck
            || base.slide_revision < shape.changed_at_slide
            || base.slide_revision - shape.changed_at_slide
                > base.version.revision - shape.changed_at_deck
        {
            return Err(Error::InvalidRevision);
        }

        let revision = ShapeRevision {
            version: DeckVersion {
                revision: next(version.revision)?,
                ..version
            },
            slide_revision: next(slide.revision)?,
            shape_revision: next(shape.revision)?,
            ..base
        };
        self.version = revision.version;
        slide.revision = revision.slide_revision;
        shape.revision = revision.shape_revision;
        shape.changed_at_deck = revision.version.revision;
        shape.changed_at_slide = revision.slide_revision;
        shape.author = Some(edit.author);
        shape.text = edit.text;
        Ok(EditOutcome::Applied(revision))
    }

    pub fn comment(&self, scope: DeckScope, id: u32) -> Result<&Comment, Error> {
        self.version(scope)?;
        self.comments.get(&id).ok_or(Error::InvalidComment)
    }

    pub fn add_comment(
        &mut self,
        scope: DeckScope,
        id: u32,
        anchor: Anchor,
        author: ActorId,
        text: &str,
    ) -> Result<CommentRevision, Error> {
        self.version(scope)?;
        if self.comments.len() >= MAX_THREADS || text.len() > MAX_TEXT_BYTES {
            return Err(Error::Limit);
        }
        if id == 0 || self.comments.contains_key(&id) || text.trim().is_empty() {
            return Err(Error::InvalidComment);
        }
        let slide = self.slides.get(&anchor.slide).ok_or(Error::InvalidAnchor)?;
        if anchor
            .object
            .is_some_and(|id| !slide.shapes.contains_key(&id))
            || anchor
                .position
                .is_some_and(|(x, y)| x > 10_000 || y > 10_000)
        {
            return Err(Error::InvalidAnchor);
        }
        self.version.revision = next(self.version.revision)?;
        let revision = CommentRevision {
            id,
            version: self.version,
        };
        self.comments.insert(
            id,
            Comment {
                revision,
                anchor,
                text: text.into(),
                author,
                state: CommentState::Open,
                changed_by: author,
            },
        );
        Ok(revision)
    }

    pub fn transition_comment(
        &mut self,
        base: CommentRevision,
        actor: ActorId,
        state: CommentState,
    ) -> Result<CommentRevision, Error> {
        use CommentState::{Open, Reopened, Resolved};
        self.version(base.version.scope)?;
        let comment = self
            .comments
            .get_mut(&base.id)
            .ok_or(Error::InvalidComment)?;
        if comment.revision != base {
            return Err(Error::StaleComment);
        }
        match (comment.state, state) {
            (Open | Reopened, Resolved) | (Resolved, Reopened) => {}
            _ => return Err(Error::InvalidTransition),
        }
        self.version.revision = next(self.version.revision)?;
        comment.revision.version = self.version;
        comment.state = state;
        comment.changed_by = actor;
        Ok(comment.revision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_presentation_format::review::ReviewShape;
    use CommentState::{Open, Reopened, Resolved};

    const SLIDE: SlideId = SlideId(256);
    const TITLE: ObjectId = ObjectId(2);
    const ANCHOR: Anchor = Anchor {
        slide: SLIDE,
        object: Some(TITLE),
        position: Some((5000, 10_000)),
    };

    fn scope() -> DeckScope {
        DeckScope {
            tenant_id: 1,
            deck_id: NodeId::new(2).unwrap(),
            source_version: VersionId::new(3).unwrap(),
        }
    }

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn slide(id: SlideId, objects: &[ObjectId]) -> ReviewSlide {
        ReviewSlide {
            id,
            hidden: false,
            shapes: objects
                .iter()
                .map(|&id| ReviewShape {
                    id,
                    text: "original".into(),
                })
                .collect(),
        }
    }

    fn deck() -> Deck {
        Deck::new(
            scope(),
            vec![
                slide(SLIDE, &[TITLE, ObjectId(3)]),
                slide(SlideId(257), &[TITLE]),
            ],
        )
        .unwrap()
    }

    fn title(deck: &Deck) -> ShapeSnapshot {
        deck.shape(scope(), SLIDE, TITLE).unwrap()
    }

    fn edit(base: ShapeRevision, author: i64, text: &str) -> ShapeEdit {
        ShapeEdit {
            base,
            author: actor(author),
            text: text.into(),
        }
    }

    #[test]
    fn independent_edits_advance_only_their_own_counters() {
        let mut deck = deck();
        let initial = title(&deck).revision;
        let sibling = deck.shape(scope(), SLIDE, ObjectId(3)).unwrap().revision;
        let other = deck.shape(scope(), SlideId(257), TITLE).unwrap().revision;
        for (base, deck_rev, slide_rev, shape_rev) in
            [(initial, 1, 1, 1), (sibling, 2, 2, 1), (other, 3, 1, 1)]
        {
            let result = deck.edit_shape(edit(base, 1, "updated")).unwrap();
            let head = deck
                .shape(scope(), base.slide, base.object)
                .unwrap()
                .revision;
            assert_eq!(result, EditOutcome::Applied(head));
            assert_eq!(head.version.revision, deck_rev);
            assert_eq!(head.slide_revision, slide_rev);
            assert_eq!(head.shape_revision, shape_rev);
        }
        let current = deck.version(scope()).unwrap();
        assert_eq!(
            deck.check_version(initial.version),
            Err(Error::VersionConflict { current })
        );
        assert_eq!(deck.check_version(current), Ok(()));
        let head = title(&deck).revision;
        assert_eq!((head.slide_revision, head.shape_revision), (2, 1));
    }

    #[test]
    fn impossible_revision_deltas_leave_independent_edits_available() {
        let mut deck = deck();
        let initial = title(&deck).revision;
        let sibling = deck.shape(scope(), SLIDE, ObjectId(3)).unwrap().revision;
        assert!(matches!(
            deck.edit_shape(edit(sibling, 1, "updated")),
            Ok(EditOutcome::Applied(_))
        ));
        let current = title(&deck);
        let mismatched = ShapeRevision {
            version: current.revision.version,
            ..initial
        };
        assert_eq!(
            deck.edit_shape(edit(mismatched, 2, "bad")),
            Err(Error::InvalidRevision)
        );
        assert_eq!(title(&deck), current);
        assert!(matches!(
            deck.edit_shape(edit(initial, 2, "independent")),
            Ok(EditOutcome::Applied(_))
        ));
        let updated = title(&deck);
        let mismatched = ShapeRevision {
            shape_revision: initial.shape_revision,
            ..updated.revision
        };
        assert_eq!(
            deck.edit_shape(edit(mismatched, 1, "bad")),
            Err(Error::InvalidRevision)
        );
        assert_eq!(title(&deck), updated);
    }

    #[test]
    fn mixed_shape_slide_and_deck_revisions_cannot_overwrite_text() -> Result<(), Error> {
        let mut deck = deck();
        let sibling = ObjectId(3);
        let first = deck.shape(scope(), SLIDE, sibling)?.revision;
        assert!(matches!(
            deck.edit_shape(edit(first, 1, "first"))?,
            EditOutcome::Applied(_)
        ));
        let comment = deck.add_comment(scope(), 1, ANCHOR, actor(1), "review")?;
        let base = title(&deck).revision;
        let EditOutcome::Applied(saved) = deck.edit_shape(edit(base, 2, "keep"))? else {
            return Err(Error::InvalidRevision);
        };
        let second = deck.shape(scope(), SLIDE, sibling)?.revision;
        assert!(matches!(
            deck.edit_shape(edit(second, 1, "second"))?,
            EditOutcome::Applied(_)
        ));
        deck.transition_comment(comment, actor(1), Resolved)?;
        let before = title(&deck);
        for mixed in [
            ShapeRevision {
                version: base.version,
                ..saved
            },
            ShapeRevision {
                slide_revision: base.slide_revision,
                ..saved
            },
            ShapeRevision {
                slide_revision: before.revision.slide_revision,
                ..saved
            },
        ] {
            assert_eq!(
                deck.edit_shape(edit(mixed, 1, "overwrite")),
                Err(Error::InvalidRevision)
            );
            assert_eq!(title(&deck), before);
        }
        assert!(matches!(
            deck.edit_shape(edit(saved, 2, "next"))?,
            EditOutcome::Applied(_)
        ));
        Ok(())
    }

    #[test]
    fn concurrent_edit_returns_both_authored_branches_without_advancing() {
        let mut deck = deck();
        let base = title(&deck).revision;
        assert!(matches!(
            deck.edit_shape(edit(base, 1, "accepted")),
            Ok(EditOutcome::Applied(_))
        ));
        let current = title(&deck);
        assert_eq!(current.text, "accepted");
        assert_eq!(current.author, Some(actor(1)));
        let conflict = deck.edit_shape(edit(base, 2, "alternative")).unwrap();
        assert_eq!(title(&deck), current);
        assert_eq!(
            conflict,
            EditOutcome::Conflict {
                current,
                proposed: edit(base, 2, "alternative")
            }
        );

        // Reverting the text cannot make an old revision current again.
        let fresh = title(&deck).revision;
        assert!(matches!(
            deck.edit_shape(edit(fresh, 1, "original")),
            Ok(EditOutcome::Applied(_))
        ));
        assert_eq!(title(&deck).revision.shape_revision, 2);
        assert!(matches!(
            deck.edit_shape(edit(base, 2, "retry")),
            Ok(EditOutcome::Conflict { .. })
        ));
    }

    #[test]
    fn anchored_comment_survives_text_edits_and_rejects_stale_transitions() {
        let mut deck = deck();
        let base = title(&deck).revision;
        let open = deck
            .add_comment(scope(), 1, ANCHOR, actor(1), "why?")
            .unwrap();
        assert_eq!(deck.comment(scope(), 1).unwrap().state, Open);
        assert_eq!(
            deck.transition_comment(open, actor(2), Reopened),
            Err(Error::InvalidTransition)
        );
        assert!(matches!(
            deck.edit_shape(edit(base, 2, "new")),
            Ok(EditOutcome::Applied(_))
        ));
        let resolved = deck.transition_comment(open, actor(2), Resolved).unwrap();
        assert_eq!(deck.comment(scope(), 1).unwrap().state, Resolved);
        assert_eq!(
            deck.transition_comment(resolved, actor(1), Resolved),
            Err(Error::InvalidTransition)
        );
        let reopened = deck
            .transition_comment(resolved, actor(3), Reopened)
            .unwrap();
        assert_eq!(reopened.version.revision, 4);
        assert_eq!(
            deck.transition_comment(open, actor(2), Resolved),
            Err(Error::StaleComment)
        );
        assert_eq!(
            deck.comment(scope(), 1).unwrap(),
            &Comment {
                revision: reopened,
                anchor: ANCHOR,
                author: actor(1),
                text: "why?".into(),
                state: Reopened,
                changed_by: actor(3),
            }
        );
        assert!(deck
            .transition_comment(reopened, actor(2), Resolved)
            .is_ok());
        assert_eq!(title(&deck).revision.shape_revision, 1);
    }

    #[test]
    fn invalid_anchors_and_duplicate_comments_do_not_replace_a_slide_comment() {
        let mut deck = deck();
        let slide_only = Anchor {
            slide: SLIDE,
            object: None,
            position: None,
        };
        let open = deck
            .add_comment(scope(), 1, slide_only, actor(1), "keep")
            .unwrap();
        for anchor in [
            Anchor {
                slide: SlideId(999),
                ..ANCHOR
            },
            Anchor {
                slide: SlideId(257),
                object: Some(ObjectId(3)),
                ..ANCHOR
            },
            Anchor {
                position: Some((10_001, 0)),
                ..ANCHOR
            },
        ] {
            assert_eq!(
                deck.add_comment(scope(), 2, anchor, actor(1), "bad"),
                Err(Error::InvalidAnchor)
            );
        }
        for (id, text) in [(0, "bad"), (1, "overwrite"), (2, " ")] {
            assert_eq!(
                deck.add_comment(scope(), id, ANCHOR, actor(2), text),
                Err(Error::InvalidComment)
            );
        }
        assert_eq!(deck.comment(scope(), 1).unwrap().anchor, slide_only);
        assert_eq!(deck.check_version(open.version), Ok(()));
    }

    #[test]
    fn foreign_tenant_deck_or_source_version_cannot_read_or_mutate() {
        let mut deck = deck();
        let open = deck
            .add_comment(scope(), 1, ANCHOR, actor(1), "keep")
            .unwrap();
        let before = title(&deck);
        for foreign in [
            DeckScope {
                tenant_id: 2,
                ..scope()
            },
            DeckScope {
                deck_id: NodeId::new(9).unwrap(),
                ..scope()
            },
            DeckScope {
                source_version: VersionId::new(9).unwrap(),
                ..scope()
            },
        ] {
            let version = DeckVersion {
                scope: foreign,
                ..open.version
            };
            let base = ShapeRevision {
                version,
                ..before.revision
            };
            assert_eq!(deck.check_version(version), Err(Error::WrongScope));
            assert_eq!(deck.shape(foreign, SLIDE, TITLE), Err(Error::WrongScope));
            assert_eq!(
                deck.edit_shape(edit(base, 1, "bad")),
                Err(Error::WrongScope)
            );
            assert_eq!(deck.comment(foreign, 1), Err(Error::WrongScope));
            assert_eq!(
                deck.add_comment(foreign, 2, ANCHOR, actor(1), "bad"),
                Err(Error::WrongScope)
            );
            let stale = CommentRevision { version, ..open };
            assert_eq!(
                deck.transition_comment(stale, actor(1), Resolved),
                Err(Error::WrongScope)
            );
        }
        assert_eq!(title(&deck), before);
        assert_eq!(deck.comment(scope(), 1).unwrap().revision, open);
    }

    #[test]
    fn import_requires_presentationml_slide_ids() {
        for id in [255, 2_147_483_648] {
            assert!(matches!(
                Deck::new(scope(), vec![slide(SlideId(id), &[TITLE])]),
                Err(Error::InvalidSlide)
            ));
        }
        let slides = vec![slide(SLIDE, &[]), slide(SlideId(2_147_483_647), &[])];
        assert!(Deck::new(scope(), slides).is_ok());
    }

    #[test]
    fn rejects_ambiguous_imports() {
        let source = slide(SLIDE, &[TITLE]);
        assert!(matches!(
            Deck::new(scope(), vec![source.clone(), source]),
            Err(Error::InvalidSlide)
        ));
        assert!(matches!(
            Deck::new(scope(), vec![slide(SLIDE, &[TITLE, TITLE])]),
            Err(Error::InvalidShape)
        ));
        assert!(matches!(
            Deck::new(
                DeckScope {
                    tenant_id: 0,
                    ..scope()
                },
                vec![slide(SLIDE, &[])]
            ),
            Err(Error::WrongScope)
        ));
    }

    #[test]
    fn future_bases_and_exhaustion_leave_every_head_unchanged() {
        let mut deck = deck();
        let open = deck
            .add_comment(scope(), 1, ANCHOR, actor(1), "keep")
            .unwrap();
        let before = title(&deck);
        let base = before.revision;
        for future in [
            ShapeRevision {
                version: DeckVersion {
                    revision: 2,
                    ..base.version
                },
                ..base
            },
            ShapeRevision {
                slide_revision: 1,
                ..base
            },
            ShapeRevision {
                shape_revision: 1,
                ..base
            },
        ] {
            assert_eq!(
                deck.edit_shape(edit(future, 2, "bad")),
                Err(Error::InvalidRevision)
            );
        }
        assert_eq!(title(&deck), before);
        deck.version.revision = u64::MAX;
        let full = title(&deck);
        assert_eq!(
            deck.edit_shape(edit(full.revision, 2, "bad")),
            Err(Error::RevisionOverflow)
        );
        assert_eq!(
            deck.transition_comment(open, actor(2), Resolved),
            Err(Error::RevisionOverflow)
        );
        assert_eq!(
            deck.add_comment(scope(), 2, ANCHOR, actor(2), "bad"),
            Err(Error::RevisionOverflow)
        );
        assert_eq!(title(&deck), full);
        assert_eq!(deck.comment(scope(), 1).unwrap().revision, open);
        assert_eq!(deck.comment(scope(), 2), Err(Error::InvalidComment));
    }
}
