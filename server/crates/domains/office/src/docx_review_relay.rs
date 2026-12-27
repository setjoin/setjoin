//! B04 Stage A. One in-memory relay per unique document epoch. The trusted
//! host supplies the reviewer roster, live authority and UTC observation time.
//! All positions count raw Unicode scalars, including pending deletions.
#![forbid(unsafe_code)]

use crate::coauthor::DocumentId;
use setjoin_contracts::ids::ActorId;
use setjoin_office_docx::redline_review_gate::MAX_AUTHOR_BYTES;
use setjoin_office_docx::review::{
    ApplyOutcome, Attribution, Author, CommentAnchor, CommentId, ReviewDocument, ReviewError,
    RevisionId, RevisionSpan, TimestampUtc,
};

pub const MAX_PARAGRAPHS: usize = 64;
/// Includes paragraph separators, pending insertions and both halves of moves.
pub const MAX_BODY_BYTES: usize = 8192;
pub const MAX_REVISIONS: usize = 64;
pub const MAX_COMMENTS: usize = 64;
pub const MAX_COMMENT_BYTES: usize = 2048;
pub const MAX_PROPERTY_BYTES: usize = 1024;
const MAX_UTC_BYTES: usize = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub document: DocumentId,
}

/// Fresh host observation, independent of the base supplied with a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub scope: Scope,
    pub actor: ActorId,
    pub can_review: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Base {
    scope: Scope,
    actor: ActorId,
    sequence: u32,
}

pub struct View<'a> {
    pub base: Base,
    pub active: ActorId,
    pub document: &'a ReviewDocument,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    One(RevisionId),
    AllByAuthor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Accept,
    Reject,
}

pub enum Action<'a> {
    Insert {
        paragraph: usize,
        offset: usize,
        text: &'a str,
    },
    Delete(RevisionSpan),
    FormatRun {
        span: RevisionSpan,
        properties_xml: &'a str,
    },
    FormatParagraph {
        paragraph: usize,
        properties_xml: &'a str,
    },
    Move {
        source: RevisionSpan,
        paragraph: usize,
        offset: usize,
    },
    Comment {
        anchor: CommentAnchor,
        body: &'a str,
    },
    Reply {
        root: CommentId,
        body: &'a str,
    },
    Resolve(CommentId),
    Reopen(CommentId),
    Decide {
        author: ActorId,
        selection: Selection,
        decision: Decision,
    },
    HandOff,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The sequence is also the new revision or comment ID for creations.
    pub operation: Attribution,
    pub decided: ApplyOutcome,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    WrongScope,
    InvalidRoster,
    Denied,
    StaleBase,
    OutOfTurn,
    Limit,
    InvalidThread,
    InvalidSelection,
    Cascade,
    Review(ReviewError),
}

impl From<ReviewError> for Error {
    fn from(error: ReviewError) -> Self {
        Self::Review(error)
    }
}

struct Reviewer {
    actor: ActorId,
    name: Author,
}

impl Reviewer {
    fn new((actor, name): (ActorId, &str)) -> Result<Self, Error> {
        if name.len() > MAX_AUTHOR_BYTES || name.trim() != name {
            return Err(Error::InvalidRoster);
        }
        Ok(Self {
            actor,
            name: Author::new(name)?,
        })
    }
}

pub struct ReviewRelay {
    scope: Scope,
    active: Reviewer,
    next: Reviewer,
    sequence: u32,
    document: ReviewDocument,
}

impl ReviewRelay {
    /// The first reviewer starts. Author labels are pinned and must be distinct
    /// because the format engine selects revisions by exact author string.
    pub fn new(
        scope: Scope,
        [first, second]: [(ActorId, &str); 2],
        paragraphs: &[&str],
    ) -> Result<Self, Error> {
        if scope.tenant_id <= 0 || scope.document.epoch.0 == 0 {
            return Err(Error::WrongScope);
        }
        let active = Reviewer::new(first)?;
        let next = Reviewer::new(second)?;
        if active.actor == next.actor || active.name == next.name {
            return Err(Error::InvalidRoster);
        }
        if paragraphs.len() > MAX_PARAGRAPHS {
            return Err(Error::Limit);
        }
        let mut bytes = paragraphs.len().checked_sub(1).ok_or(Error::Limit)?;
        for text in paragraphs {
            bytes = bytes.checked_add(text.len()).ok_or(Error::Limit)?;
            if bytes > MAX_BODY_BYTES {
                return Err(Error::Limit);
            }
        }
        Ok(Self {
            scope,
            active,
            next,
            sequence: 0,
            document: ReviewDocument::from_paragraphs(paragraphs.iter().copied())?,
        })
    }

    fn author(&self, actor: ActorId) -> Option<&Author> {
        [&self.active, &self.next]
            .into_iter()
            .find(|reviewer| reviewer.actor == actor)
            .map(|reviewer| &reviewer.name)
    }

    pub fn read(&self, access: Access) -> Result<View<'_>, Error> {
        if access.scope != self.scope {
            return Err(Error::WrongScope);
        }
        if !access.can_review || self.author(access.actor).is_none() {
            return Err(Error::Denied);
        }
        Ok(View {
            base: Base {
                scope: self.scope,
                actor: access.actor,
                sequence: self.sequence,
            },
            active: self.active.actor,
            document: &self.document,
        })
    }

    /// Re-read after every successful operation, including a change of turn.
    /// Sequence orders equal timestamps and is never reused after a decision.
    pub fn apply(
        &mut self,
        access: Access,
        base: Base,
        timestamp_utc: &str,
        action: Action<'_>,
    ) -> Result<Receipt, Error> {
        if self.read(access)?.base != base {
            return Err(Error::StaleBase);
        }
        if access.actor != self.active.actor {
            return Err(Error::OutOfTurn);
        }
        if timestamp_utc.len() > MAX_UTC_BYTES {
            return Err(Error::Limit);
        }
        let sequence = self.sequence.checked_add(1).ok_or(Error::Limit)?;
        let operation = Attribution::new(
            sequence,
            self.active.name.clone(),
            TimestampUtc::new(timestamp_utc)?,
        );
        let decided = self.execute(action, operation.clone())?;
        self.sequence = sequence;
        Ok(Receipt { operation, decided })
    }

    fn execute(&mut self, action: Action<'_>, by: Attribution) -> Result<ApplyOutcome, Error> {
        match action {
            Action::HandOff => std::mem::swap(&mut self.active, &mut self.next),
            Action::Decide {
                author,
                selection,
                decision,
            } => {
                let name = self.author(author).ok_or(Error::InvalidSelection)?;
                let mut candidate = self.document.clone();
                let decided = decide(&mut candidate, name, selection, decision)?;
                self.document = candidate;
                return Ok(decided);
            }
            Action::Comment { anchor, body } => {
                self.check_comment(body)?;
                self.document
                    .add_comment(by, body, anchor.paragraph, anchor.start, anchor.end)?;
            }
            Action::Reply { root, body } => {
                self.check_root(root, false)?;
                self.check_comment(body)?;
                self.document.reply_to_comment(root, by, body)?;
            }
            Action::Resolve(root) => {
                self.check_root(root, false)?;
                self.document.resolve_comment(root)?;
            }
            Action::Reopen(root) => {
                self.check_root(root, true)?;
                self.document.reopen_comment(root)?;
            }
            _ if self.document.revision_count() >= MAX_REVISIONS => return Err(Error::Limit),
            Action::Insert {
                paragraph,
                offset,
                text,
            } => {
                let bytes = self
                    .document
                    .raw_text()
                    .len()
                    .checked_add(text.len())
                    .ok_or(Error::Limit)?;
                if bytes > MAX_BODY_BYTES {
                    return Err(Error::Limit);
                }
                self.document.track_insertion(paragraph, offset, text, by)?;
            }
            Action::Delete(span) => {
                self.document
                    .track_deletion(span.paragraph, span.start, span.end, by)?;
            }
            Action::FormatRun {
                span,
                properties_xml,
            } => {
                if properties_xml.len() > MAX_PROPERTY_BYTES {
                    return Err(Error::Limit);
                }
                self.document.track_run_format_change(
                    span.paragraph,
                    span.start,
                    span.end,
                    properties_xml,
                    by,
                )?;
            }
            Action::FormatParagraph {
                paragraph,
                properties_xml,
            } => {
                if properties_xml.len() > MAX_PROPERTY_BYTES {
                    return Err(Error::Limit);
                }
                self.document
                    .track_paragraph_format_change(paragraph, properties_xml, by)?;
            }
            Action::Move {
                source,
                paragraph,
                offset,
            } => {
                // The source is already bounded. Stage at most one extra copy.
                let mut candidate = self.document.clone();
                candidate.track_move(
                    source.paragraph,
                    source.start,
                    source.end,
                    paragraph,
                    offset,
                    by,
                )?;
                if candidate.raw_text().len() > MAX_BODY_BYTES {
                    return Err(Error::Limit);
                }
                self.document = candidate;
            }
        }
        Ok(ApplyOutcome::default())
    }

    fn check_comment(&self, body: &str) -> Result<(), Error> {
        if self.document.comment_count() >= MAX_COMMENTS || body.len() > MAX_COMMENT_BYTES {
            return Err(Error::Limit);
        }
        if body.trim().is_empty() {
            return Err(Error::InvalidThread);
        }
        Ok(())
    }

    fn check_root(&self, id: CommentId, resolved: bool) -> Result<(), Error> {
        let root = self.document.comment(id).ok_or(Error::InvalidThread)?;
        if root.parent_id().is_some() || root.is_resolved() != resolved {
            return Err(Error::InvalidThread);
        }
        Ok(())
    }
}

fn decide(
    document: &mut ReviewDocument,
    author: &Author,
    selection: Selection,
    decision: Decision,
) -> Result<ApplyOutcome, Error> {
    let outcome = match selection {
        Selection::One(id) => {
            if document.revision(id).map(|r| r.author()) != Some(author) {
                return Err(Error::InvalidSelection);
            }
            match decision {
                Decision::Accept => document.accept_revision(id)?,
                Decision::Reject => document.reject_revision(id)?,
            }
        }
        Selection::AllByAuthor => match decision {
            Decision::Accept => document.accept_by_author(author)?,
            Decision::Reject => document.reject_by_author(author)?,
        },
    };
    if !outcome.cascade_removed().is_empty() {
        return Err(Error::Cascade);
    }
    if outcome.applied().is_empty() {
        return Err(Error::InvalidSelection);
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests;
