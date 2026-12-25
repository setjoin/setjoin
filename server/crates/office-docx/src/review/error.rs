//! Errors for the dual-author review and tracked-changes model.

use std::fmt;

/// Why a review operation or fragment parse was rejected.
///
/// Every model mutation is atomic: on error the document is unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewError {
    /// A text, body, author or comment string contains a character outside
    /// the supported XML 1.0 / review text set (including lone `\r`).
    InvalidXmlCharacter { character: char },
    /// An author attribution is empty, whitespace-only or invalid in XML.
    InvalidAuthor(String),
    /// A UTC timestamp is not a strict RFC 3339 UTC instant.
    InvalidTimestamp(String),
    /// A tracked insertion supplied no text.
    EmptyText,
    /// A comment or reply body is empty.
    EmptyCommentBody,
    /// No paragraph exists at the requested index.
    ParagraphOutOfRange { index: usize, count: usize },
    /// A character position is outside the paragraph's raw text.
    PositionOutOfRange {
        paragraph: usize,
        index: usize,
        count: usize,
    },
    /// A character range is outside the paragraph's raw text.
    RangeOutOfRange {
        paragraph: usize,
        start: usize,
        end: usize,
        count: usize,
    },
    /// A range is empty or inverted.
    EmptyRange {
        paragraph: usize,
        start: usize,
        end: usize,
    },
    /// Two revisions claim the same revision id.
    DuplicateRevisionId(u32),
    /// Two comments claim the same comment id.
    DuplicateCommentId(u32),
    /// A revision id was requested or referenced without metadata.
    RevisionNotFound(u32),
    /// A comment id was requested without a comment.
    CommentNotFound(u32),
    /// A revision metadata entry has no characters (including an empty
    /// `w:ins`/`w:del` wrapper fragment).
    EmptyRevision(u32),
    /// A revision annotation is stored under the wrong insertion/deletion kind.
    WrongRevisionKind { id: u32 },
    /// A revision's annotated characters are not contiguous within a paragraph.
    NonContiguousRevision(u32),
    /// Two revision ranges cross, or a new insertion would fall strictly
    /// inside a revision authored by a different author and inherit its
    /// annotations.
    OverlappingRevisions { first: u32, second: u32 },
    /// `w:ins`/`w:del` nesting exceeds the supported depth bound.
    RevisionNestingTooDeep { limit: usize },
    /// A reply references a comment id that does not exist.
    UnknownCommentParent { comment_id: u32, parent_id: u32 },
    /// Comment parent links contain a cycle.
    CommentCycle(u32),
    /// A comment marker or reference names an unknown comment id.
    UnknownCommentReference(u32),
    /// A root comment has no `commentRangeStart`.
    MissingCommentRangeStart(u32),
    /// A root comment has no `commentRangeEnd`.
    MissingCommentRangeEnd(u32),
    /// A root comment has more than one `commentRangeStart`.
    DuplicateCommentRangeStart(u32),
    /// A root comment has more than one `commentRangeEnd`.
    DuplicateCommentRangeEnd(u32),
    /// A comment range end precedes its start.
    CommentRangeOutOfOrder(u32),
    /// A comment range starts and ends in different paragraphs.
    CommentRangeAcrossParagraphs(u32),
    /// A comment (root or threaded reply) has no `w:commentReference` run.
    MissingCommentReference(u32),
    /// A comment (root or threaded reply) has more than one `w:commentReference`.
    DuplicateCommentReference(u32),
    /// A `w:commentReference` is not anchored after its thread root's range
    /// end.
    CommentReferenceMisplaced(u32),
    /// A reply comment carries a document marker; replies inherit the thread
    /// anchor and have no independent markers.
    UnexpectedCommentMarker(u32),
    /// Retained for compatibility; reply `w:commentReference` anchors are now
    /// valid and required.
    UnexpectedCommentReference(u32),
    /// `w:comment` carries a non-standard attribute such as `w:parent` or
    /// `w:resolved`; thread metadata must use `w15:commentsEx`.
    NonStandardCommentAttribute(String),
    /// A comment paragraph or comment id has a malformed or out-of-range
    /// `w14:paraId` (valid values are `0x00000001..=0x7FFFFFFF`).
    InvalidCommentParaId(String),
    /// Two comment paragraphs or `w15:commentEx` entries share a `paraId`.
    DuplicateCommentParaId(String),
    /// A `w15:commentEx` references a `w15:paraId` with no matching comment
    /// paragraph.
    UnknownCommentParaId(String),
    /// A `w15:commentEx` has a `w15:paraIdParent` with no matching comment
    /// paragraph.
    DanglingCommentExParent {
        para_id: String,
        parent_para_id: String,
    },
    /// Formatting property XML (or its `w:rPrChange`/`w:pPrChange` snapshot)
    /// is malformed or cannot be applied to the selected target.
    InvalidFormatting(String),
    /// A `w:moveFrom`/`w:moveTo` range marker pair is missing or does not
    /// pair by `w:name`.
    UnpairedMoveRange(String),
    /// Two move range markers reuse the same bookmark id.
    DuplicateMoveRangeId(u32),
    /// Paired `w:moveFrom`/`w:moveTo` elements disagree on author or date.
    MoveAttributionMismatch { id: u32 },
    /// Source and destination text of a move revision differ.
    MoveTextMismatch { id: u32 },
    /// A move destination insertion point falls strictly inside the source
    /// range.
    MoveDestinationInsideSource,
    /// No free numeric id remains for a move's auxiliary OOXML annotation.
    RevisionIdSpaceExhausted,
    /// An XML fragment is not well-formed.
    MalformedXml {
        fragment: &'static str,
        detail: String,
    },
    /// The document fragment is structurally malformed.
    MalformedDocument(String),
    /// The comments fragment is structurally malformed.
    MalformedComments(String),
    /// The `w15:commentsEx` extension fragment is structurally malformed.
    MalformedCommentsExtended(String),
    /// An element outside the supported review fragment subset was found.
    UnsupportedElement(String),
}

impl fmt::Display for ReviewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidXmlCharacter { character } => write!(
                f,
                "character U+{:04X} is not valid in review XML text",
                *character as u32
            ),
            Self::InvalidAuthor(value) => write!(f, "invalid author attribution: {value:?}"),
            Self::InvalidTimestamp(value) => {
                write!(f, "invalid UTC timestamp attribution: {value:?}")
            }
            Self::EmptyText => write!(f, "tracked insertion text must not be empty"),
            Self::EmptyCommentBody => write!(f, "comment body must not be empty"),
            Self::ParagraphOutOfRange { index, count } => {
                write!(f, "paragraph index {index} is out of range (count {count})")
            }
            Self::PositionOutOfRange {
                paragraph,
                index,
                count,
            } => write!(
                f,
                "character position {index} is out of range in paragraph {paragraph} (count {count})"
            ),
            Self::RangeOutOfRange {
                paragraph,
                start,
                end,
                count,
            } => write!(
                f,
                "character range {start}..{end} is out of range in paragraph {paragraph} (count {count})"
            ),
            Self::EmptyRange {
                paragraph,
                start,
                end,
            } => write!(
                f,
                "character range {start}..{end} in paragraph {paragraph} is empty or inverted"
            ),
            Self::DuplicateRevisionId(id) => write!(f, "revision id {id} is already used"),
            Self::DuplicateCommentId(id) => write!(f, "comment id {id} is already used"),
            Self::RevisionNotFound(id) => write!(f, "revision {id} does not exist"),
            Self::CommentNotFound(id) => write!(f, "comment {id} does not exist"),
            Self::EmptyRevision(id) => {
                write!(f, "revision {id} covers no characters")
            }
            Self::WrongRevisionKind { id } => {
                write!(f, "revision {id} has an annotation of the wrong kind")
            }
            Self::NonContiguousRevision(id) => {
                write!(f, "revision {id} does not cover a contiguous run of text")
            }
            Self::OverlappingRevisions { first, second } => write!(
                f,
                "revisions {first} and {second} are not disjoint; revisions must be disjoint or nested within the same author"
            ),
            Self::RevisionNestingTooDeep { limit } => write!(
                f,
                "revision nesting exceeds the maximum depth of {limit}"
            ),
            Self::UnknownCommentParent {
                comment_id,
                parent_id,
            } => write!(
                f,
                "comment {comment_id} replies to missing parent {parent_id}"
            ),
            Self::CommentCycle(id) => write!(f, "comment {id} participates in a parent cycle"),
            Self::UnknownCommentReference(id) => {
                write!(f, "comment marker/reference names unknown comment {id}")
            }
            Self::MissingCommentRangeStart(id) => {
                write!(f, "comment {id} is missing w:commentRangeStart")
            }
            Self::MissingCommentRangeEnd(id) => {
                write!(f, "comment {id} is missing w:commentRangeEnd")
            }
            Self::DuplicateCommentRangeStart(id) => {
                write!(f, "comment {id} has duplicate w:commentRangeStart")
            }
            Self::DuplicateCommentRangeEnd(id) => {
                write!(f, "comment {id} has duplicate w:commentRangeEnd")
            }
            Self::CommentRangeOutOfOrder(id) => {
                write!(f, "comment {id} range end precedes its start")
            }
            Self::CommentRangeAcrossParagraphs(id) => {
                write!(f, "comment {id} range crosses paragraphs")
            }
            Self::MissingCommentReference(id) => {
                write!(f, "comment {id} is missing w:commentReference")
            }
            Self::DuplicateCommentReference(id) => {
                write!(f, "comment {id} has duplicate w:commentReference")
            }
            Self::CommentReferenceMisplaced(id) => {
                write!(f, "comment {id} reference does not follow its range end")
            }
            Self::UnexpectedCommentMarker(id) => {
                write!(f, "reply comment {id} must not have document markers")
            }
            Self::UnexpectedCommentReference(id) => {
                write!(f, "reply comment {id} must not have a comment reference")
            }
            Self::NonStandardCommentAttribute(attribute) => write!(
                f,
                "non-standard attribute {attribute} on w:comment; thread and resolved state must use w15:commentsEx"
            ),
            Self::InvalidCommentParaId(value) => {
                write!(f, "invalid comment w14:paraId: {value:?}")
            }
            Self::DuplicateCommentParaId(value) => {
                write!(f, "duplicate comment paraId: {value:?}")
            }
            Self::UnknownCommentParaId(value) => write!(
                f,
                "w15:commentEx references unknown comment paraId {value:?}"
            ),
            Self::DanglingCommentExParent {
                para_id,
                parent_para_id,
            } => write!(
                f,
                "w15:commentEx paraId {para_id:?} has dangling paraIdParent {parent_para_id:?}"
            ),
            Self::InvalidFormatting(detail) => write!(f, "invalid formatting: {detail}"),
            Self::UnpairedMoveRange(detail) => write!(f, "unpaired move range: {detail}"),
            Self::DuplicateMoveRangeId(id) => write!(f, "move range id {id} is already used"),
            Self::MoveAttributionMismatch { id } => {
                write!(f, "move revision {id} has mismatched author/date across move parts")
            }
            Self::MoveTextMismatch { id } => {
                write!(f, "move revision {id} source and destination text differ")
            }
            Self::MoveDestinationInsideSource => {
                write!(f, "move destination cannot be inserted inside the move source range")
            }
            Self::RevisionIdSpaceExhausted => {
                write!(f, "no free numeric id remains for revision serialization")
            }
            Self::MalformedXml { fragment, detail } => {
                write!(f, "malformed {fragment} XML fragment: {detail}")
            }
            Self::MalformedDocument(detail) => {
                write!(f, "malformed document fragment: {detail}")
            }
            Self::MalformedComments(detail) => {
                write!(f, "malformed comments fragment: {detail}")
            }
            Self::MalformedCommentsExtended(detail) => {
                write!(f, "malformed commentsEx fragment: {detail}")
            }
            Self::UnsupportedElement(detail) => {
                write!(f, "unsupported review fragment element: {detail}")
            }
        }
    }
}

impl std::error::Error for ReviewError {}
