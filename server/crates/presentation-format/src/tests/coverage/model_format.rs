//! Coverage for `model.rs` public value types and `Display` impls.
use crate::{
    EditError, ObjectId, PlaceholderKind, ReadOnlyCode, ReadOnlyReason, SaveError, SlideId,
};

#[test]
fn slide_and_object_ids_display_decimal_values() {
    assert_eq!(SlideId(256).to_string(), "256");
    assert_eq!(SlideId(256).get(), 256);
    assert_eq!(ObjectId(7).to_string(), "7");
    assert_eq!(ObjectId(7).get(), 7);
}

#[test]
fn placeholder_kind_round_trips_all_admitted_roles() {
    let cases = [
        (PlaceholderKind::Title, "title", true),
        (PlaceholderKind::Body, "body", true),
        (PlaceholderKind::CenteredTitle, "ctrTitle", true),
        (PlaceholderKind::Subtitle, "subTitle", true),
        (PlaceholderKind::Date, "dt", false),
        (PlaceholderKind::Footer, "ftr", false),
        (PlaceholderKind::SlideNumber, "sldNum", false),
        (PlaceholderKind::Header, "hdr", false),
        (PlaceholderKind::Object, "obj", true),
    ];
    for (kind, raw, content) in cases {
        assert_eq!(kind.as_str(), raw);
        assert_eq!(PlaceholderKind::parse(raw), Some(kind));
        assert_eq!(
            kind.is_content(),
            content,
            "content classification for {raw}"
        );
    }
    assert_eq!(PlaceholderKind::parse("pic"), None);
    assert_eq!(PlaceholderKind::parse(""), None);
}

#[test]
fn read_only_codes_have_machine_stable_strings_and_display() {
    let cases = [
        (ReadOnlyCode::Archive, "archive"),
        (ReadOnlyCode::NotPresentation, "not-presentation"),
        (ReadOnlyCode::Encrypted, "encrypted"),
        (ReadOnlyCode::EncryptedOrLegacy, "encrypted-or-legacy"),
        (ReadOnlyCode::MacroEnabled, "macro-enabled"),
        (ReadOnlyCode::MalformedXml, "malformed-xml"),
        (ReadOnlyCode::UnsupportedEncoding, "unsupported-encoding"),
        (ReadOnlyCode::UnsupportedMarkup, "unsupported-markup"),
        (ReadOnlyCode::MissingPart, "missing-part"),
        (ReadOnlyCode::UnsupportedPart, "unsupported-part"),
        (ReadOnlyCode::ExternalRelationship, "external-relationship"),
        (ReadOnlyCode::BrokenRelationship, "broken-relationship"),
        (
            ReadOnlyCode::UnsupportedRelationship,
            "unsupported-relationship",
        ),
        (ReadOnlyCode::MissingContentType, "missing-content-type"),
        (
            ReadOnlyCode::UnsupportedContentType,
            "unsupported-content-type",
        ),
        (
            ReadOnlyCode::UnsupportedPresentation,
            "unsupported-presentation",
        ),
        (ReadOnlyCode::UnsupportedSlide, "unsupported-slide"),
        (ReadOnlyCode::UnsupportedExtension, "unsupported-extension"),
        (
            ReadOnlyCode::InconsistentPresentation,
            "inconsistent-presentation",
        ),
        (ReadOnlyCode::InconsistentSections, "inconsistent-sections"),
        (ReadOnlyCode::LimitExceeded, "limit-exceeded"),
    ];
    for (code, text) in cases {
        assert_eq!(code.as_str(), text);
        assert_eq!(code.to_string(), text);
    }
}

#[test]
fn read_only_reason_display_is_code_colon_detail() {
    let reason = ReadOnlyReason {
        code: ReadOnlyCode::MissingPart,
        detail: "required part x is missing".to_owned(),
    };
    assert_eq!(
        reason.to_string(),
        "missing-part: required part x is missing"
    );
    let boxed: Box<dyn std::error::Error> = Box::new(reason);
    assert!(boxed.to_string().starts_with("missing-part:"));
}

#[test]
fn edit_error_display_covers_every_variant() {
    let slide = SlideId(256);
    let object = ObjectId(7);
    let cases: Vec<(EditError, &str)> = vec![
        (EditError::UnknownSlide(slide), "slide 256 does not exist"),
        (
            EditError::UnknownObject { slide, object },
            "slide 256 has no top-level object 7",
        ),
        (
            EditError::SlideIndexOutOfRange { index: 2, len: 1 },
            "slide index 2 is out of range (len 1)",
        ),
        (
            EditError::NoTextBody { slide, object },
            "object 7 on slide 256 has no text body",
        ),
        (
            EditError::ParagraphIndexOutOfRange {
                slide,
                object,
                index: 3,
                paragraphs: 2,
            },
            "paragraph 3 is out of range for object 7 on slide 256 (2 paragraphs)",
        ),
        (
            EditError::UnsupportedParagraph {
                slide,
                object,
                index: 3,
                detail: "why".to_owned(),
            },
            "paragraph 3 of object 7 on slide 256 is outside the text slice: why",
        ),
        (
            EditError::ParagraphRunCountMismatch {
                slide,
                object,
                index: 3,
                expected: 2,
                actual: 1,
            },
            "paragraph 3 of object 7 on slide 256 accepts 2 run text(s); 1 supplied",
        ),
        (
            EditError::InvalidText("bad".to_owned()),
            "invalid text: bad",
        ),
        (
            EditError::SlideIdSpaceExhausted,
            "no unused PowerPoint slide id remains",
        ),
        (
            EditError::SlidePartSpaceExhausted,
            "no unused slide part number remains",
        ),
        (
            EditError::RelationshipIdSpaceExhausted,
            "no unused presentation relationship id remains",
        ),
        (
            EditError::InvalidEdit("bad value".to_owned()),
            "invalid edit: bad value",
        ),
        (
            EditError::Integrity("oops".to_owned()),
            "post-edit integrity check failed: oops",
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(error.to_string(), expected);
        let boxed: Box<dyn std::error::Error> = Box::new(error);
        assert_eq!(boxed.to_string(), expected);
    }
}

#[test]
fn save_error_display_covers_both_variants() {
    let reason = ReadOnlyReason {
        code: ReadOnlyCode::Archive,
        detail: "detail".to_owned(),
    };
    let invalid = SaveError::InvalidState(reason);
    assert_eq!(
        invalid.to_string(),
        "current state failed validation: archive: detail"
    );
    let archive = SaveError::Archive("zip failed".to_owned());
    assert_eq!(
        archive.to_string(),
        "could not write the OPC archive: zip failed"
    );
    let boxed: Box<dyn std::error::Error> = Box::new(archive);
    assert!(boxed.to_string().contains("zip failed"));
}
