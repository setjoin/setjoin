//! Failure and read-only reason types for the narrow DOCX slice.

use std::fmt;
use std::path::PathBuf;

/// Hard cap on collected read-only reasons so a hostile package cannot make
/// opening allocate without bound. Reports beyond the cap are still read-only;
/// their detail is simply omitted.
pub(crate) const MAX_REASONS: usize = 64;

pub(crate) fn push_reason(reasons: &mut Vec<ReadOnlyReason>, reason: ReadOnlyReason) {
    if reasons.len() < MAX_REASONS {
        reasons.push(reason);
    }
}

/// Why a DOCX package can be opened for reading but must not be modified.
///
/// A non-empty list on [`Document::read_only_reasons`](crate::Document::read_only_reasons)
/// means the document is read-only. The slice deliberately covers only the
/// explicitly supported text/run subset, so preserving an unknown object is not
/// assumed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOnlyReason {
    /// A ZIP entry is outside the allowlisted DOCX part set (for example a
    /// header, footer, comment, footnote, image, chart or custom XML part).
    UnsupportedPart(String),
    /// A macro-enabled main content type, VBA project, ActiveX part or other
    /// executable document extension was detected.
    MacroEnabled(String),
    /// The main content type is a WordprocessingML variant outside this slice,
    /// such as a template.
    UnsupportedContentType(String),
    /// A package/document relationship type is outside the allowlisted
    /// metadata, style and theme relationships.
    UnsupportedRelationship(String),
    /// A relationship targets an external resource.
    ExternalRelationship(String),
    /// Tracked insertions, deletions, moves or formatting revisions were found
    /// in the body or in `word/settings.xml`.
    TrackedChanges(String),
    /// Editing restrictions were enabled in `word/settings.xml`.
    EditingRestriction(String),
    /// A body, paragraph or run element is outside the supported subset (for
    /// example `w:tbl`, `w:drawing`, `w:hyperlink`, `w:fldSimple` or `w:sdt`).
    UnsupportedElement(String),
    /// A paragraph/run/whitespace property is outside the supported subset
    /// (for example `w:numPr`, `w:framePr`, a list definition, an unexpected
    /// attribute or `w:sectPr` inside a paragraph).
    UnsupportedProperty(String),
    /// Whitespace is ambiguous without `xml:space="preserve"`, or a literal
    /// tab/newline appears inside `w:t` instead of an exposed whitespace node.
    AmbiguousWhitespace(String),
    /// The document structure is outside the supported shape (for example a
    /// `w:sectPr` that is not the final body element, non-whitespace text
    /// directly under `w:body`, or comments inside a paragraph).
    UnsupportedStructure(String),
}

impl ReadOnlyReason {
    /// Stable machine-readable code for callers and assertions.
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedPart(_) => "unsupported_part",
            Self::MacroEnabled(_) => "macro_enabled",
            Self::UnsupportedContentType(_) => "unsupported_content_type",
            Self::UnsupportedRelationship(_) => "unsupported_relationship",
            Self::ExternalRelationship(_) => "external_relationship",
            Self::TrackedChanges(_) => "tracked_changes",
            Self::EditingRestriction(_) => "editing_restriction",
            Self::UnsupportedElement(_) => "unsupported_element",
            Self::UnsupportedProperty(_) => "unsupported_property",
            Self::AmbiguousWhitespace(_) => "ambiguous_whitespace",
            Self::UnsupportedStructure(_) => "unsupported_structure",
        }
    }

    /// Human-readable detail naming the offending part, element or property.
    pub fn detail(&self) -> &str {
        match self {
            Self::UnsupportedPart(detail)
            | Self::MacroEnabled(detail)
            | Self::UnsupportedContentType(detail)
            | Self::UnsupportedRelationship(detail)
            | Self::ExternalRelationship(detail)
            | Self::TrackedChanges(detail)
            | Self::EditingRestriction(detail)
            | Self::UnsupportedElement(detail)
            | Self::UnsupportedProperty(detail)
            | Self::AmbiguousWhitespace(detail)
            | Self::UnsupportedStructure(detail) => detail,
        }
    }
}

impl fmt::Display for ReadOnlyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.detail())
    }
}

/// Why opening a byte slice as a DOCX package or WordprocessingML body failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    /// The compressed input exceeds [`Limits::max_package_bytes`](crate::Limits::max_package_bytes).
    PackageTooLarge { bytes: usize, limit: usize },
    /// The package declares more entries than allowed.
    TooManyEntries { declared: usize, limit: usize },
    /// A ZIP entry is encrypted; encrypted packages are not supported.
    EncryptedEntry(String),
    /// A ZIP entry name is empty, non-UTF-8, absolute, contains a backslash or
    /// contains `.`/`..` path components.
    UnsafeEntryName(String),
    /// Two ZIP entries share the same decoded name.
    DuplicateEntry(String),
    /// Summed declared uncompressed sizes, or the shared actual decompressed
    /// bytes read while inspecting the package, exceed the configured limit.
    TotalUncompressedTooLarge { bytes: u64, limit: u64 },
    /// A required or inspected part exceeds its bounded read limit.
    PartTooLarge {
        part: String,
        bytes: usize,
        limit: usize,
    },
    /// `word/document.xml` is not valid UTF-8.
    DocumentXmlNotUtf8,
    /// The ZIP container could not be opened or an entry could not be read.
    InvalidZip(String),
    /// A required package part is absent.
    MissingPart(String),
    /// A required XML part is malformed or has an invalid root element.
    InvalidXml { part: String, detail: String },
    /// The main content type is not a WordprocessingML document at all.
    NotWordDocument(String),
    /// The WordprocessingML document lacks a usable `w:body`.
    InvalidDocument(String),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PackageTooLarge { bytes, limit } => {
                write!(f, "DOCX package is {bytes} bytes, limit is {limit}")
            }
            Self::TooManyEntries { declared, limit } => {
                write!(
                    f,
                    "DOCX package declares {declared} entries, limit is {limit}"
                )
            }
            Self::EncryptedEntry(name) => write!(f, "ZIP entry is encrypted: {name}"),
            Self::UnsafeEntryName(name) => write!(f, "unsafe ZIP entry name: {name}"),
            Self::DuplicateEntry(name) => write!(f, "duplicate ZIP entry name: {name}"),
            Self::TotalUncompressedTooLarge { bytes, limit } => {
                write!(f, "uncompressed size {bytes} exceeds limit {limit}")
            }
            Self::PartTooLarge { part, bytes, limit } => {
                write!(f, "part {part} is {bytes} bytes, limit is {limit}")
            }
            Self::DocumentXmlNotUtf8 => write!(f, "word/document.xml is not valid UTF-8"),
            Self::InvalidZip(detail) => write!(f, "invalid ZIP package: {detail}"),
            Self::MissingPart(part) => write!(f, "required DOCX part is missing: {part}"),
            Self::InvalidXml { part, detail } => write!(f, "invalid XML in {part}: {detail}"),
            Self::NotWordDocument(detail) => write!(f, "not a WordprocessingML document: {detail}"),
            Self::InvalidDocument(detail) => {
                write!(f, "invalid WordprocessingML document: {detail}")
            }
        }
    }
}

impl std::error::Error for OpenError {}

/// Why an in-memory text edit was rejected. Rejected edits leave the document
/// model exactly as it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditError {
    /// The document was opened read-only; the reasons are repeated here.
    ReadOnly { reasons: Vec<ReadOnlyReason> },
    /// No paragraph exists at the requested index.
    ParagraphOutOfRange { index: usize, count: usize },
    /// No run exists at the requested index within the paragraph.
    RunOutOfRange {
        paragraph: usize,
        index: usize,
        count: usize,
    },
    /// No paragraph exists at the requested insertion index. `index == count`
    /// appends after the last paragraph.
    ParagraphInsertOutOfRange { index: usize, count: usize },
    /// No run exists at the requested insertion index within the paragraph.
    /// `index == count` appends after the last run.
    RunInsertOutOfRange {
        paragraph: usize,
        index: usize,
        count: usize,
    },
    /// A [`RunFormat::Keep`](crate::RunFormat::Keep) index does not name an
    /// original run. `paragraph` is `None` when inserting a new paragraph,
    /// which has no original runs to copy formatting from.
    KeepRunOutOfRange {
        paragraph: Option<usize>,
        index: usize,
        count: usize,
    },
    /// Whole-paragraph replacement would silently flatten differently formatted
    /// runs. Edit the runs individually with [`set_run_text`](crate::Document::set_run_text).
    MixedRunStyles { paragraph: usize },
    /// An explicitly authored run format field cannot be written as a valid
    /// WordprocessingML attribute.
    InvalidRunStyle { field: &'static str },
    /// A newly inserted paragraph's style id cannot be written as a valid
    /// WordprocessingML attribute.
    InvalidParagraphStyle { field: &'static str },
    /// The replacement contains a character that cannot appear in XML 1.0 text.
    InvalidXmlCharacter { character: char },
}

impl fmt::Display for EditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadOnly { reasons } => write!(
                f,
                "document is read-only and cannot be edited: {}",
                reasons
                    .iter()
                    .map(ReadOnlyReason::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            Self::ParagraphOutOfRange { index, count } => {
                write!(f, "paragraph index {index} is out of range (count {count})")
            }
            Self::RunOutOfRange {
                paragraph,
                index,
                count,
            } => write!(
                f,
                "run index {index} is out of range in paragraph {paragraph} (count {count})"
            ),
            Self::ParagraphInsertOutOfRange { index, count } => write!(
                f,
                "paragraph insertion index {index} is out of range (count {count})"
            ),
            Self::RunInsertOutOfRange {
                paragraph,
                index,
                count,
            } => write!(
                f,
                "run insertion index {index} is out of range in paragraph {paragraph} (count {count})"
            ),
            Self::KeepRunOutOfRange {
                paragraph,
                index,
                count,
            } => match paragraph {
                Some(paragraph) => write!(
                    f,
                    "run format references run {index} in paragraph {paragraph} (count {count})"
                ),
                None => write!(
                    f,
                    "a new paragraph has no original run {index} to keep formatting from"
                ),
            },
            Self::MixedRunStyles { paragraph } => write!(
                f,
                "paragraph {paragraph} has runs with different formatting; edit runs individually"
            ),
            Self::InvalidRunStyle { field } => {
                write!(f, "run style field {field} is not valid WordprocessingML")
            }
            Self::InvalidParagraphStyle { field } => {
                write!(
                    f,
                    "paragraph style field {field} is not valid WordprocessingML"
                )
            }
            Self::InvalidXmlCharacter { character } => {
                write!(
                    f,
                    "character U+{:04X} is not valid XML 1.0 text",
                    *character as u32
                )
            }
        }
    }
}

impl std::error::Error for EditError {}

/// Why producing an independent DOCX copy failed. No input bytes are mutated
/// by any of these failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveError {
    /// Read-only documents cannot be saved as modified copies.
    ReadOnly { reasons: Vec<ReadOnlyReason> },
    /// The rendered `word/document.xml` would exceed the configured limit.
    DocumentTooLarge { bytes: usize, limit: usize },
    /// The replacement and unchanged entries together exceed the reopen limit.
    /// `bytes` is capped at `u64::MAX` if the sum overflows.
    TotalUncompressedTooLarge { bytes: u64, limit: u64 },
    /// The produced ZIP would exceed the configured package limit.
    PackageTooLarge { bytes: usize, limit: usize },
    /// Rebuilding the ZIP package failed.
    Package(String),
}

impl fmt::Display for SaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadOnly { reasons } => write!(
                f,
                "read-only document cannot be saved: {}",
                reasons
                    .iter()
                    .map(ReadOnlyReason::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            Self::DocumentTooLarge { bytes, limit } => {
                write!(
                    f,
                    "rendered word/document.xml is {bytes} bytes, limit is {limit}"
                )
            }
            Self::TotalUncompressedTooLarge { bytes, limit } if bytes == limit => {
                write!(f, "uncompressed DOCX size overflows the {limit}-byte limit")
            }
            Self::TotalUncompressedTooLarge { bytes, limit } => {
                write!(f, "uncompressed DOCX size {bytes} exceeds limit {limit}")
            }
            Self::PackageTooLarge { bytes, limit } => {
                write!(f, "saved DOCX package is {bytes} bytes, limit is {limit}")
            }
            Self::Package(detail) => write!(f, "could not rebuild DOCX package: {detail}"),
        }
    }
}

impl std::error::Error for SaveError {}

/// Why saving an independent copy to a filesystem path was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveCopyError {
    /// Building the copy failed before any destination file was created.
    Save(SaveError),
    /// The destination already exists. This includes the original document
    /// path: saving is always Save As to a new path, never overwrite.
    DestinationExists(PathBuf),
    /// Creating or writing the new destination failed. A file this call
    /// created is removed; existing files are never touched.
    Io { path: PathBuf, detail: String },
}

impl fmt::Display for SaveCopyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Save(error) => write!(f, "{error}"),
            Self::DestinationExists(path) => {
                write!(
                    f,
                    "refusing to overwrite existing destination: {}",
                    path.display()
                )
            }
            Self::Io { path, detail } => {
                write!(
                    f,
                    "could not write new copy at {}: {detail}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for SaveCopyError {}

impl From<SaveError> for SaveCopyError {
    fn from(error: SaveError) -> Self {
        Self::Save(error)
    }
}
