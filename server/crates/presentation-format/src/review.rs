//! Local, synthetic review revisions. These snapshots are separate from PPTX.
//! The host supplies authenticated membership on every operation and owns the
//! revision sequence across branches. No read operation returns a mutable view.

mod codec;
mod versions;

use std::collections::BTreeMap;

use crate::{ObjectId, SlideId, FIRST_OBJECT_ID};
pub use versions::*;

pub const MAX_SLIDES: usize = 128;
pub const MAX_SHAPES: usize = 32;
pub const MAX_THREADS: usize = 128;
pub const MAX_REPLIES: usize = 32;
pub const MAX_DEPTH: usize = 8;
pub const MAX_TEXT_BYTES: usize = 2048;
pub const MAX_AUTHOR_BYTES: usize = 128;
pub const MAX_SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewError {
    Denied,
    Limit,
    InvalidSlide,
    InvalidShape,
    InvalidAnchor,
    InvalidThread,
    InvalidMessage,
    InvalidDate,
    InvalidSnapshot,
    RevisionOverflow,
}

use ReviewError::*;
type Result<T> = std::result::Result<T, ReviewError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Owner,
    Editor,
    ReadOnly,
    Removed { revoked_at_revision: u64 },
}

/// Trusted host context, never read from the serialized review.
#[derive(Clone, Copy, Debug)]
pub struct Member<'a> {
    pub actor: &'a str,
    pub role: Role,
}

impl Member<'_> {
    fn read(self, revision: u64) -> Result<()> {
        if matches!(self.role, Role::Removed { revoked_at_revision } if revision >= revoked_at_revision)
        {
            return Err(Denied);
        }
        check_actor(self.actor)
    }

    fn write(self) -> Result<()> {
        match self.role {
            Role::Owner | Role::Editor => check_actor(self.actor),
            Role::ReadOnly | Role::Removed { .. } => Err(Denied),
        }
    }
}

fn check_actor(actor: &str) -> Result<()> {
    if actor.len() > MAX_AUTHOR_BYTES
        || actor.trim().is_empty()
        || actor.chars().any(char::is_control)
    {
        return Err(Denied);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub actor: String,
    /// Calendar date at day precision (YYYY-MM-DD).
    pub date: String,
}

impl Stamp {
    fn new(actor: &str, date: &str) -> Result<Self> {
        check_actor(actor)?;
        let [y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2] = *date.as_bytes() else {
            return Err(InvalidDate);
        };
        let number = |digits: &[u8]| {
            digits.iter().try_fold(0u32, |n, &d| {
                char::from(d)
                    .to_digit(10)
                    .map(|v| n * 10 + v)
                    .ok_or(InvalidDate)
            })
        };
        let year = number(&[y1, y2, y3, y4])?;
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days = match number(&[m1, m2])? {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            _ => return Err(InvalidDate),
        };
        if year == 0 || !(1..=days).contains(&number(&[d1, d2])?) {
            return Err(InvalidDate);
        }
        Ok(Self {
            actor: actor.into(),
            date: date.into(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewShape {
    pub id: ObjectId,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewSlide {
    pub id: SlideId,
    pub hidden: bool,
    pub shapes: Vec<ReviewShape>,
}

/// Stable across reorder. Optional slide-relative (x, y) in basis points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub slide: SlideId,
    pub object: Option<ObjectId>,
    pub position: Option<(u32, u32)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comment {
    /// Zero-based index of an earlier message. Only the root has no parent.
    pub parent: Option<usize>,
    pub author: Stamp,
    pub edited: Option<Stamp>,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommentThread {
    pub anchor: Anchor,
    pub messages: Vec<Comment>,
    pub resolved_by: Option<Stamp>,
}

fn check_text(text: &str) -> Result<()> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(Limit);
    }
    if text.trim().is_empty() {
        return Err(InvalidMessage);
    }
    Ok(())
}

impl CommentThread {
    fn push(&mut self, message: Comment) -> Result<()> {
        if self.messages.len() > MAX_REPLIES {
            return Err(Limit);
        }
        if message.parent.is_none() != self.messages.is_empty() {
            return Err(InvalidMessage);
        }
        let mut parent = message.parent;
        let mut depth = 0;
        while let Some(index) = parent {
            depth += 1;
            if depth > MAX_DEPTH {
                return Err(Limit);
            }
            parent = self.messages.get(index).ok_or(InvalidMessage)?.parent;
        }
        self.messages.push(message);
        Ok(())
    }
}

/// Opaque even to Debug. Use read, compare_versions or export for guarded access.
pub struct DeckVersion {
    revision: u64,
    slides: Vec<ReviewSlide>,
    threads: BTreeMap<u32, CommentThread>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ReviewView<'a> {
    pub revision: u64,
    pub slides: &'a [ReviewSlide],
    pub threads: &'a BTreeMap<u32, CommentThread>,
}

impl DeckVersion {
    pub fn new(member: Member<'_>, revision: u64, slides: Vec<ReviewSlide>) -> Result<Self> {
        member.write()?;
        Self::build(revision, slides)
    }

    fn build(revision: u64, slides: Vec<ReviewSlide>) -> Result<Self> {
        if slides.len() > MAX_SLIDES {
            return Err(Limit);
        }
        if slides.is_empty() {
            return Err(InvalidSlide);
        }
        for (i, slide) in slides.iter().enumerate() {
            if slide.id.0 == 0 || slides[..i].iter().any(|s| s.id == slide.id) {
                return Err(InvalidSlide);
            }
            if slide.shapes.len() > MAX_SHAPES {
                return Err(Limit);
            }
            for (j, shape) in slide.shapes.iter().enumerate() {
                if shape.id.0 < FIRST_OBJECT_ID
                    || slide.shapes[..j].iter().any(|s| s.id == shape.id)
                {
                    return Err(InvalidShape);
                }
                if shape.text.len() > MAX_TEXT_BYTES {
                    return Err(Limit);
                }
            }
        }
        Ok(Self {
            revision,
            slides,
            threads: BTreeMap::new(),
        })
    }

    pub fn read(&self, member: Member<'_>) -> Result<ReviewView<'_>> {
        member.read(self.revision)?;
        Ok(ReviewView {
            revision: self.revision,
            slides: &self.slides,
            threads: &self.threads,
        })
    }

    fn insert_thread(&mut self, id: u32, thread: CommentThread) -> Result<()> {
        if self.threads.len() >= MAX_THREADS {
            return Err(Limit);
        }
        if id == 0 || thread.messages.is_empty() || self.threads.contains_key(&id) {
            return Err(InvalidThread);
        }
        let anchor = thread.anchor;
        let slide = self
            .slides
            .iter()
            .find(|s| s.id == anchor.slide)
            .ok_or(InvalidAnchor)?;
        if anchor
            .object
            .is_some_and(|object| !slide.shapes.iter().any(|s| s.id == object))
            || anchor.position.is_some_and(|(x, y)| x > 10000 || y > 10000)
        {
            return Err(InvalidAnchor);
        }
        self.threads.insert(id, thread);
        Ok(())
    }

    fn next_revision(&self, member: Member<'_>) -> Result<u64> {
        member.write()?;
        self.revision.checked_add(1).ok_or(RevisionOverflow)
    }

    pub fn edit_slide_text(
        &mut self,
        member: Member<'_>,
        slide: SlideId,
        object: ObjectId,
        text: &str,
    ) -> Result<()> {
        let next = self.next_revision(member)?;
        if text.len() > MAX_TEXT_BYTES {
            return Err(Limit);
        }
        let slide = self
            .slides
            .iter_mut()
            .find(|s| s.id == slide)
            .ok_or(InvalidSlide)?;
        let shape = slide
            .shapes
            .iter_mut()
            .find(|s| s.id == object)
            .ok_or(InvalidShape)?;
        shape.text = text.into();
        self.revision = next;
        Ok(())
    }

    pub fn add_comment(
        &mut self,
        member: Member<'_>,
        thread_id: u32,
        anchor: Anchor,
        text: &str,
        date: &str,
    ) -> Result<()> {
        let next = self.next_revision(member)?;
        check_text(text)?;
        let root = Comment {
            parent: None,
            author: Stamp::new(member.actor, date)?,
            text: text.into(),
            edited: None,
        };
        self.insert_thread(
            thread_id,
            CommentThread {
                anchor,
                messages: vec![root],
                resolved_by: None,
            },
        )?;
        self.revision = next;
        Ok(())
    }

    pub fn reply(
        &mut self,
        member: Member<'_>,
        thread_id: u32,
        parent: usize,
        text: &str,
        date: &str,
    ) -> Result<usize> {
        let next = self.next_revision(member)?;
        check_text(text)?;
        let thread = self.threads.get_mut(&thread_id).ok_or(InvalidThread)?;
        let index = thread.messages.len();
        thread.push(Comment {
            parent: Some(parent),
            author: Stamp::new(member.actor, date)?,
            text: text.into(),
            edited: None,
        })?;
        self.revision = next;
        Ok(index)
    }

    pub fn edit_comment(
        &mut self,
        member: Member<'_>,
        thread_id: u32,
        index: usize,
        text: &str,
        date: &str,
    ) -> Result<()> {
        let next = self.next_revision(member)?;
        check_text(text)?;
        let message = self
            .threads
            .get_mut(&thread_id)
            .ok_or(InvalidThread)?
            .messages
            .get_mut(index)
            .ok_or(InvalidMessage)?;
        message.edited = Some(Stamp::new(member.actor, date)?);
        message.text = text.into();
        self.revision = next;
        Ok(())
    }

    pub fn resolve(&mut self, member: Member<'_>, thread_id: u32, date: &str) -> Result<()> {
        let next = self.next_revision(member)?;
        let thread = self.threads.get_mut(&thread_id).ok_or(InvalidThread)?;
        thread.resolved_by = Some(Stamp::new(member.actor, date)?);
        self.revision = next;
        Ok(())
    }
}
