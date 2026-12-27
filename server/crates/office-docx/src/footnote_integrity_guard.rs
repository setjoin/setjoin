//! Read-only validation of unpacked WordprocessingML parts with ID-free errors.
//!
//! Each positive ID must occur once as a body reference and once as a
//! definition of the same kind. Footnotes and endnotes have independent ID
//! spaces. Typed separators (-1 and 0) are unique but never reference targets.
//! Notes may contain their own display marker, never another note or reference.

#![forbid(unsafe_code)]

use crate::footnote_ref_integrity as integrity;
pub use integrity::{Counts, NoteKind, MAX_NOTE_BYTES, MAX_NOTE_REFERENCES, MAX_TOTAL_BYTES};

/// Only the failure category and, where known, the note kind are disclosed.
/// The underlying error is deliberately discarded, including its source chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Limit,
    InvalidMarkup,
    InvalidId(NoteKind),
    ReservedReference(NoteKind),
    InvalidType(NoteKind),
    DuplicateReference(NoteKind),
    DuplicateDefinition(NoteKind),
    MissingDefinition(NoteKind),
    OrphanDefinition(NoteKind),
    NestedReference(NoteKind),
    UnsafeRelationship,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX note integrity error {self:?}")
    }
}

impl std::error::Error for Error {}

/// Check a complete document and its optional footnote and endnote parts.
/// Pass `None` for an absent part. Explicit relationship references are refused.
///
/// Uses the bounded parser in [`crate::footnote_ref_integrity`]. Each part is
/// limited to the default [`crate::Limits`] document XML size and 64 levels of
/// elements. Both kinds share [`MAX_TOTAL_BYTES`] and [`MAX_NOTE_REFERENCES`].
/// Each definition, including its markup, is limited to [`MAX_NOTE_BYTES`].
/// Counts exclude separators and are returned only after all checks succeed.
pub fn validate(
    document_xml: &str,
    footnotes_xml: Option<&str>,
    endnotes_xml: Option<&str>,
) -> Result<Counts, Error> {
    integrity::validate(document_xml, footnotes_xml, endnotes_xml).map_err(redact)
}

// Match exhaustively so a new diagnostic must be reviewed before it can cross
// this boundary. Even static parser messages stay out of the public error.
fn redact(error: integrity::Error) -> Error {
    use integrity::Error as Raw;

    match error {
        Raw::Limit(_) => Error::Limit,
        Raw::Invalid(_) => Error::InvalidMarkup,
        Raw::InvalidId(kind) => Error::InvalidId(kind),
        Raw::ReservedReference(kind, _) => Error::ReservedReference(kind),
        Raw::InvalidType(kind, _) => Error::InvalidType(kind),
        Raw::DuplicateReference(kind, _) => Error::DuplicateReference(kind),
        Raw::DuplicateDefinition(kind, _) => Error::DuplicateDefinition(kind),
        Raw::MissingDefinition(kind, _) => Error::MissingDefinition(kind),
        Raw::OrphanDefinition(kind, _) => Error::OrphanDefinition(kind),
        Raw::NestedReference(kind, _) => Error::NestedReference(kind),
        Raw::UnsafeRelationship => Error::UnsafeRelationship,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::WML_NS as W;
    use NoteKind::{Endnote, Footnote};

    fn document(run: &str) -> String {
        format!(
            "<w:document xmlns:w='{W}'><w:body><w:p><w:r>{run}</w:r></w:p></w:body></w:document>"
        )
    }

    fn footnotes(notes: &str) -> String {
        format!("<w:footnotes xmlns:w='{W}'>{notes}</w:footnotes>")
    }

    fn endnotes(notes: &str) -> String {
        format!("<w:endnotes xmlns:w='{W}'>{notes}</w:endnotes>")
    }

    #[test]
    fn counts_exact_matches_per_kind_excluding_separators_and_markers() {
        assert_eq!(validate(&document(""), None, None), Ok(Counts::default()));
        let doc = document("<w:footnoteReference w:id='7'/><w:endnoteReference w:id='7'/>");
        let feet = footnotes(
            "<w:footnote w:id='-1' w:type='separator'/>
             <w:footnote w:id='0' w:type='continuationSeparator'/>
             <w:footnote w:id='7'><w:p><w:r><w:footnoteRef/></w:r></w:p></w:footnote>",
        );
        let ends =
            endnotes("<w:endnote w:id='7'><w:p><w:r><w:endnoteRef/></w:r></w:p></w:endnote>");
        assert_eq!(
            validate(&doc, Some(&feet), Some(&ends)),
            Ok(Counts {
                footnotes: 1,
                endnotes: 1,
            })
        );
    }

    #[test]
    fn rejects_duplicate_numeric_ids_on_either_side() {
        let doc = document("<w:endnoteReference w:id='7'/>");
        let ends = endnotes("<w:endnote w:id='7'/><w:endnote w:id='07'/>");
        assert_eq!(
            validate(&doc, None, Some(&ends)),
            Err(Error::DuplicateDefinition(Endnote))
        );
        let doc = document("<w:footnoteReference w:id='7'/><w:footnoteReference w:id='07'/>");
        let feet = footnotes("<w:footnote w:id='7'/>");
        assert_eq!(
            validate(&doc, Some(&feet), None),
            Err(Error::DuplicateReference(Footnote))
        );
    }

    #[test]
    fn rejects_missing_cross_kind_mismatched_and_orphan_definitions() {
        let doc = document("<w:footnoteReference w:id='7'/>");
        let ends = endnotes("<w:endnote w:id='7'/>");
        let feet = footnotes("<w:footnote w:id='8'/>");
        for (foot, end) in [
            (None, None),
            (None, Some(ends.as_str())),
            (Some(feet.as_str()), None),
        ] {
            assert_eq!(
                validate(&doc, foot, end),
                Err(Error::MissingDefinition(Footnote))
            );
        }
        assert_eq!(
            validate(&document(""), None, Some(&ends)),
            Err(Error::OrphanDefinition(Endnote))
        );
    }

    #[test]
    fn rejects_nested_references_of_either_kind_and_embedded_definitions() {
        let doc = document("<w:footnoteReference w:id='7'/><w:endnoteReference w:id='7'/>");
        let valid_feet = footnotes("<w:footnote w:id='7'/>");
        let valid_ends = endnotes("<w:endnote w:id='7'/>");
        for edge in [
            "<w:footnoteReference w:id='7'/>",
            "<w:endnoteReference w:id='7'/>",
        ] {
            let run = format!("<w:p><w:r>{edge}</w:r></w:p>");
            let feet = footnotes(&format!("<w:footnote w:id='7'>{run}</w:footnote>"));
            let ends = endnotes(&format!("<w:endnote w:id='7'>{run}</w:endnote>"));
            assert_eq!(
                validate(&doc, Some(&feet), Some(&valid_ends)),
                Err(Error::NestedReference(Footnote))
            );
            assert_eq!(
                validate(&doc, Some(&valid_feet), Some(&ends)),
                Err(Error::NestedReference(Endnote))
            );
        }
        let feet = footnotes("<w:footnote w:id='7'><w:footnote w:id='8'/></w:footnote>");
        assert_eq!(
            validate(&doc, Some(&feet), Some(&valid_ends)),
            Err(Error::InvalidMarkup)
        );
    }

    #[test]
    fn diagnostics_carry_no_input_or_source_error() {
        for id in ["123456789", "987654321"] {
            let doc = document(&format!("<w:endnoteReference w:id='{id}'/>"));
            let error = validate(&doc, None, None).unwrap_err();
            assert_eq!(format!("{error:?}"), "MissingDefinition(Endnote)");
            assert_eq!(
                error.to_string(),
                "DOCX note integrity error MissingDefinition(Endnote)"
            );
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    #[test]
    fn malformed_xml_invalid_ids_and_reserved_targets_fail_closed() {
        assert_eq!(validate("<broken", None, None), Err(Error::InvalidMarkup));
        for id in ["", "2147483648", "7.1", "-2"] {
            let doc = document(&format!("<w:footnoteReference w:id='{id}'/>"));
            assert_eq!(validate(&doc, None, None), Err(Error::InvalidId(Footnote)));
        }
        let doc = document("<w:endnoteReference w:id='0'/>");
        assert_eq!(
            validate(&doc, None, None),
            Err(Error::ReservedReference(Endnote))
        );
        let feet = footnotes("<w:footnote w:id='-1'/>");
        assert_eq!(
            validate(&document(""), Some(&feet), None),
            Err(Error::InvalidType(Footnote))
        );
        let doc = document("<w:footnoteReference id='7'/>");
        assert_eq!(validate(&doc, None, None), Err(Error::UnsafeRelationship));
    }

    #[test]
    fn limits_depth_and_aggregate_xml_before_parsing() {
        // Document, body, paragraph and run consume four levels.
        let nested = |n| document(&format!("{}{}", "<w:sdt>".repeat(n), "</w:sdt>".repeat(n)));
        assert_eq!(validate(&nested(60), None, None), Ok(Counts::default()));
        assert_eq!(validate(&nested(61), None, None), Err(Error::Limit));
        let part = " ".repeat(MAX_TOTAL_BYTES / 2);
        assert_eq!(validate(&part, Some(&part), Some("x")), Err(Error::Limit));
    }

    #[test]
    fn combined_definition_budget_applies_even_to_unreferenced_notes() {
        let notes: String = (1..=MAX_NOTE_REFERENCES)
            .map(|id| format!("<w:footnote w:id='{id}'/>"))
            .collect();
        let feet = footnotes(&notes);
        let ends = endnotes("<w:endnote w:id='1'/>");
        assert_eq!(
            validate(&document(""), Some(&feet), Some(&ends)),
            Err(Error::Limit)
        );
    }
}
