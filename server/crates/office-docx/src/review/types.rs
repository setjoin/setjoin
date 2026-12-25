//! Immutable attribution, revision, comment and result types.

use std::fmt;

use super::error::ReviewError;

/// A stable revision identifier within one review document.
pub type RevisionId = u32;
/// A stable comment identifier within one review document.
pub type CommentId = u32;

/// A non-empty, XML-safe author attribution.
///
/// The value is immutable once created. It is stored in attributes, so tab,
/// line-feed and carriage-return characters (which XML would normalize) are
/// rejected.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Author(String);

impl Author {
    /// Validate and create an author attribution.
    pub fn new(value: impl Into<String>) -> Result<Self, ReviewError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(ReviewError::InvalidAuthor(value));
        }
        for character in value.chars() {
            if !is_valid_text_char(character) || matches!(character, '\t' | '\n' | '\r') {
                return Err(ReviewError::InvalidAuthor(value));
            }
        }
        Ok(Self(value))
    }

    /// The rendered author string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Author {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A strict RFC 3339 UTC instant (`YYYY-MM-DDTHH:MM:SS[.fraction]Z`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimestampUtc(String);

impl TimestampUtc {
    /// Validate and create a UTC timestamp attribution.
    pub fn new(value: impl Into<String>) -> Result<Self, ReviewError> {
        let value = value.into();
        validate_timestamp(&value)?;
        Ok(Self(value))
    }

    /// The rendered timestamp string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TimestampUtc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Immutable `(author, timestamp_utc, id)` attribution shared by comments and
/// tracked revisions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Attribution {
    id: u32,
    author: Author,
    timestamp_utc: TimestampUtc,
}

impl Attribution {
    /// Build an attribution from already-validated parts.
    pub fn new(id: u32, author: Author, timestamp_utc: TimestampUtc) -> Self {
        Self {
            id,
            author,
            timestamp_utc,
        }
    }

    /// Validate string parts and build an attribution.
    pub fn parse(
        id: u32,
        author: impl Into<String>,
        timestamp_utc: impl Into<String>,
    ) -> Result<Self, ReviewError> {
        let author = Author::new(author)?;
        let timestamp_utc = TimestampUtc::new(timestamp_utc)?;
        Ok(Self::new(id, author, timestamp_utc))
    }

    /// The immutable numeric id.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// The immutable author.
    pub fn author(&self) -> &Author {
        &self.author
    }

    /// The immutable UTC timestamp.
    pub fn timestamp_utc(&self) -> &TimestampUtc {
        &self.timestamp_utc
    }
}

/// Kind of a tracked revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RevisionKind {
    /// Text inserted by a tracked change (`w:ins`); kept on accept, removed on
    /// reject.
    Insert,
    /// Text deleted by a tracked change (`w:del`); removed on accept, kept on
    /// reject.
    Delete,
    /// Formatting changed by `w:rPrChange`/`w:pPrChange`; accepting keeps the
    /// current formatting, rejecting restores the previous snapshot.
    FormatChange,
    /// Text moved by a paired `w:moveFrom`/`w:moveTo` and matching range
    /// markers; accepting keeps the destination and removes the source,
    /// rejecting keeps the source and removes the destination.
    Move,
}

impl RevisionKind {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Insert => "insert",
            Self::Delete => "delete",
            Self::FormatChange => "format_change",
            Self::Move => "move",
        }
    }
}

/// Whether a formatting revision targets a run range or a whole paragraph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FormatChangeScope {
    /// Run-level `w:rPrChange` targeting a contiguous run range.
    Run,
    /// Paragraph-level `w:pPrChange` targeting one paragraph.
    Paragraph,
}

/// Current target of a tracked formatting change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatChangeTarget {
    /// Run-level formatting change over `start..end` characters of
    /// `paragraph`'s raw text.
    Run {
        /// Paragraph index.
        paragraph: usize,
        /// Inclusive character start offset.
        start: usize,
        /// Exclusive character end offset.
        end: usize,
    },
    /// Paragraph-level formatting change on `paragraph`.
    Paragraph {
        /// Paragraph index.
        paragraph: usize,
    },
}

/// Resolved source and destination of a tracked move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveRange {
    /// Move group name shared by the paired `w:moveFrom`/`w:moveTo` range
    /// markers (`w:name`).
    pub name: String,
    /// Source span (`w:moveFrom`) in the document raw text.
    pub source: RevisionSpan,
    /// Destination span (`w:moveTo`) in the document raw text.
    pub destination: RevisionSpan,
    /// Moved text shared by source and destination.
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RevisionDetail {
    Text,
    FormatRun { previous: String },
    FormatParagraph { previous: String },
    Move { name: String },
}

/// A tracked revision: immutable attribution plus kind-specific detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    pub(super) attribution: Attribution,
    pub(super) kind: RevisionKind,
    pub(super) detail: RevisionDetail,
}

impl Revision {
    pub(super) fn new(attribution: Attribution, kind: RevisionKind) -> Self {
        Self {
            attribution,
            kind,
            detail: RevisionDetail::Text,
        }
    }

    pub(super) fn new_format_run(attribution: Attribution, previous: String) -> Self {
        Self {
            attribution,
            kind: RevisionKind::FormatChange,
            detail: RevisionDetail::FormatRun { previous },
        }
    }

    pub(super) fn new_format_paragraph(attribution: Attribution, previous: String) -> Self {
        Self {
            attribution,
            kind: RevisionKind::FormatChange,
            detail: RevisionDetail::FormatParagraph { previous },
        }
    }

    pub(super) fn new_move(attribution: Attribution, name: String) -> Self {
        Self {
            attribution,
            kind: RevisionKind::Move,
            detail: RevisionDetail::Move { name },
        }
    }

    /// Immutable attribution.
    pub fn attribution(&self) -> &Attribution {
        &self.attribution
    }

    /// Revision id.
    pub fn id(&self) -> RevisionId {
        self.attribution.id()
    }

    /// Author attribution.
    pub fn author(&self) -> &Author {
        self.attribution.author()
    }

    /// UTC timestamp attribution.
    pub fn timestamp_utc(&self) -> &TimestampUtc {
        self.attribution.timestamp_utc()
    }

    /// Revision kind.
    pub fn kind(&self) -> RevisionKind {
        self.kind
    }

    /// Scope of a formatting revision, or `None` for other kinds.
    pub fn format_change_scope(&self) -> Option<FormatChangeScope> {
        match (&self.kind, &self.detail) {
            (RevisionKind::FormatChange, RevisionDetail::FormatRun { .. }) => {
                Some(FormatChangeScope::Run)
            }
            (RevisionKind::FormatChange, RevisionDetail::FormatParagraph { .. }) => {
                Some(FormatChangeScope::Paragraph)
            }
            _ => None,
        }
    }

    /// Canonical inner XML of the previous `w:rPr`/`w:pPr` snapshot for a
    /// formatting revision, or `None` for other kinds.
    pub fn previous_format_xml(&self) -> Option<&str> {
        match &self.detail {
            RevisionDetail::FormatRun { previous }
            | RevisionDetail::FormatParagraph { previous } => Some(previous),
            _ => None,
        }
    }

    /// Move group name (`w:name`) for a move revision, or `None` for other
    /// kinds.
    pub fn move_name(&self) -> Option<&str> {
        match &self.detail {
            RevisionDetail::Move { name } => Some(name),
            _ => None,
        }
    }

    pub(super) fn detail(&self) -> &RevisionDetail {
        &self.detail
    }
}

/// A comment or threaded reply.
///
/// Root comments own the anchored document range; replies inherit the thread's
/// root anchor and have no independent markers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    pub(super) attribution: Attribution,
    pub(super) body: String,
    pub(super) parent: Option<CommentId>,
    pub(super) resolved: bool,
}

impl Comment {
    pub(super) fn new(
        attribution: Attribution,
        body: String,
        parent: Option<CommentId>,
        resolved: bool,
    ) -> Self {
        Self {
            attribution,
            body,
            parent,
            resolved,
        }
    }

    /// Immutable attribution.
    pub fn attribution(&self) -> &Attribution {
        &self.attribution
    }

    /// Comment id.
    pub fn id(&self) -> CommentId {
        self.attribution.id()
    }

    /// Author attribution.
    pub fn author(&self) -> &Author {
        self.attribution.author()
    }

    /// UTC timestamp attribution.
    pub fn timestamp_utc(&self) -> &TimestampUtc {
        self.attribution.timestamp_utc()
    }

    /// Comment body.
    pub fn body(&self) -> &str {
        &self.body
    }

    /// Parent comment id for a reply, or `None` for a root comment.
    pub fn parent_id(&self) -> Option<CommentId> {
        self.parent
    }

    /// Whether the comment's thread is resolved.
    pub fn is_resolved(&self) -> bool {
        self.resolved
    }
}

/// Anchored text range of a comment thread in the document's raw text.
///
/// `paragraph` is the paragraph index and `start..end` are character offsets
/// into that paragraph's [`raw text`](super::ReviewDocument::raw_paragraph_text),
/// including tracked insertions and deletions. Accepting or rejecting a
/// revision can shrink a range to empty without losing the comment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommentAnchor {
    /// Paragraph index.
    pub paragraph: usize,
    /// Inclusive character start offset.
    pub start: usize,
    /// Exclusive character end offset.
    pub end: usize,
}

/// Character span of a tracked revision in the document's raw text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionSpan {
    /// Paragraph index.
    pub paragraph: usize,
    /// Inclusive character start offset.
    pub start: usize,
    /// Exclusive character end offset.
    pub end: usize,
}

/// Revisions accepted/rejected by one action.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplyOutcome {
    pub(super) applied: Vec<RevisionId>,
    pub(super) cascade_removed: Vec<RevisionId>,
}

impl ApplyOutcome {
    pub(super) fn new(applied: Vec<RevisionId>, cascade_removed: Vec<RevisionId>) -> Self {
        Self {
            applied,
            cascade_removed,
        }
    }

    /// Requested revisions that were accepted or rejected, sorted by id.
    pub fn applied(&self) -> &[RevisionId] {
        &self.applied
    }

    /// Nested revisions removed because accepting/rejecting an outer revision
    /// deleted all of their text, sorted by id.
    pub fn cascade_removed(&self) -> &[RevisionId] {
        &self.cascade_removed
    }

    /// True when neither list contains a revision.
    pub fn is_empty(&self) -> bool {
        self.applied.is_empty() && self.cascade_removed.is_empty()
    }
}

/// Deterministic OOXML fragments for the review model.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OoxmlFragments {
    /// `<w:body>` fragment containing paragraphs, tracked revisions and
    /// comment range/reference markers.
    pub document_xml: String,
    /// `<w:comments>` fragment containing root comments, replies, and the
    /// `w14:paraId` link on each comment's final paragraph.
    pub comments_xml: String,
    /// `<w15:commentsEx>` fragment (`word/commentsExtended.xml` equivalent)
    /// carrying comment threading (`w15:paraIdParent`) and resolved state
    /// (`w15:done`), linked by `w15:paraId`.
    pub comments_extended_xml: String,
}

impl OoxmlFragments {
    /// Build a fragment pair without comment extension metadata.
    pub fn new(document_xml: impl Into<String>, comments_xml: impl Into<String>) -> Self {
        Self {
            document_xml: document_xml.into(),
            comments_xml: comments_xml.into(),
            comments_extended_xml: String::new(),
        }
    }

    /// Build all three review fragments including `w15:commentsEx`.
    pub fn new_with_comments_extended(
        document_xml: impl Into<String>,
        comments_xml: impl Into<String>,
        comments_extended_xml: impl Into<String>,
    ) -> Self {
        Self {
            document_xml: document_xml.into(),
            comments_xml: comments_xml.into(),
            comments_extended_xml: comments_extended_xml.into(),
        }
    }
}

/// True for characters that survive the review XML round trip unchanged.
///
/// This is the XML 1.0 `Char` set minus carriage return (which XML parsers
/// normalize to LF) and excludes all other controls.
pub(super) fn is_valid_text_char(character: char) -> bool {
    matches!(
        character as u32,
        0x9 | 0xA | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
    )
}

pub(super) fn validate_text(text: &str) -> Result<(), ReviewError> {
    for character in text.chars() {
        if !is_valid_text_char(character) {
            return Err(ReviewError::InvalidXmlCharacter { character });
        }
    }
    Ok(())
}

pub(super) fn validate_move_name(name: &str) -> Result<(), ReviewError> {
    if name.trim().is_empty() {
        return Err(ReviewError::InvalidFormatting(
            "move group name must not be empty".to_string(),
        ));
    }
    validate_text(name)?;
    if name
        .chars()
        .any(|character| matches!(character, '\t' | '\n' | '\r'))
    {
        return Err(ReviewError::InvalidFormatting(
            "move group name must not contain tab or line-break characters".to_string(),
        ));
    }
    Ok(())
}

pub(super) fn validate_comment_body(body: &str) -> Result<(), ReviewError> {
    if body.is_empty() {
        return Err(ReviewError::EmptyCommentBody);
    }
    validate_text(body)
}

fn parse_digits(value: &str) -> Option<u32> {
    if value.is_empty() {
        return None;
    }
    let mut result: u32 = 0;
    for byte in value.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        result = result
            .checked_mul(10)?
            .checked_add(u32::from(byte - b'0'))?;
    }
    Some(result)
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn validate_timestamp(value: &str) -> Result<(), ReviewError> {
    let invalid = || ReviewError::InvalidTimestamp(value.to_string());
    if !value.is_ascii() || value.len() < 20 {
        return Err(invalid());
    }
    let bytes = value.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(invalid());
    }
    let year = parse_digits(&value[0..4]).ok_or_else(invalid)?;
    let month = parse_digits(&value[5..7]).ok_or_else(invalid)?;
    let day = parse_digits(&value[8..10]).ok_or_else(invalid)?;
    let hour = parse_digits(&value[11..13]).ok_or_else(invalid)?;
    let minute = parse_digits(&value[14..16]).ok_or_else(invalid)?;
    let second = parse_digits(&value[17..19]).ok_or_else(invalid)?;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(invalid());
    }
    let tail = &value[19..];
    if tail == "Z" {
        return Ok(());
    }
    let Some(fraction_and_z) = tail.strip_prefix('.') else {
        return Err(invalid());
    };
    let Some(fraction) = fraction_and_z.strip_suffix('Z') else {
        return Err(invalid());
    };
    if fraction.is_empty()
        || fraction.len() > 9
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(invalid());
    }
    Ok(())
}
