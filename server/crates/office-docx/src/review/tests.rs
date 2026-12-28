//! Unit tests for the B04 review model.

use super::*;
use crate::package::WML_NS;

const DOC_OPEN: &str =
    "<w:body xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">";
const COMMENTS_OPEN: &str =
    "<w:comments xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" xmlns:w14=\"http://schemas.microsoft.com/office/word/2010/wordml\">";
const W14: &str = "http://schemas.microsoft.com/office/word/2010/wordml";
const W15: &str = "http://schemas.microsoft.com/office/word/2012/wordml";
const COMMENTS_EX_OPEN: &str =
    "<w15:commentsEx xmlns:w15=\"http://schemas.microsoft.com/office/word/2012/wordml\">";

fn attr(id: u32, author: &str, timestamp: &str) -> Attribution {
    Attribution::parse(id, author, timestamp).expect("valid attribution")
}

fn alice(id: u32, timestamp: &str) -> Attribution {
    attr(id, "Alice", timestamp)
}

fn bob(id: u32, timestamp: &str) -> Attribution {
    attr(id, "Bob", timestamp)
}

fn char_find(text: &str, needle: &str) -> usize {
    let byte = text.find(needle).expect("needle present");
    text[..byte].chars().count()
}

fn char_range(text: &str, needle: &str) -> (usize, usize) {
    let start = char_find(text, needle);
    (start, start + needle.chars().count())
}

#[test]
fn empty_document_has_no_text_or_revisions() {
    let document = ReviewDocument::empty();
    assert_eq!(document.paragraph_count(), 0);
    assert_eq!(document.raw_text(), "");
    assert_eq!(document.accepted_text(), "");
    assert_eq!(document.rejected_text(), "");
    assert_eq!(document.revision_count(), 0);
    assert_eq!(document.comment_count(), 0);
}

#[test]
fn author_validation_rejects_empty_whitespace_and_unsafe_characters() {
    assert_eq!(Author::new("Alice").expect("valid").as_str(), "Alice");
    assert_eq!(
        Author::new("  A & B <c>  ").expect("valid").as_str(),
        "  A & B <c>  "
    );
    assert_eq!(Author::new("审阅者").expect("valid").as_str(), "审阅者");
    for bad in [
        "",
        "   ",
        "\tAlice",
        "Ali\nce",
        "Ali\rce",
        "Ali\0ce",
        "Ali\u{1}ce",
    ] {
        assert!(
            matches!(Author::new(bad), Err(ReviewError::InvalidAuthor(_))),
            "author {bad:?} must be rejected"
        );
        assert!(!Author::new(bad)
            .expect_err("rejected")
            .to_string()
            .is_empty());
    }
}

#[test]
fn timestamp_validation_is_strict_rfc3339_utc() {
    for good in [
        "2024-06-15T19:50:00Z",
        "2024-02-29T00:00:00Z",
        "2000-02-29T23:59:59.123456789Z",
        "2024-01-01T00:00:00.0Z",
    ] {
        assert_eq!(
            TimestampUtc::new(good).expect("valid timestamp").as_str(),
            good
        );
    }
    for bad in [
        "",
        "2024-06-15",
        "2024-06-15T19:50:00",
        "2024-06-15T19:50:00+00:00",
        "2024-06-15t19:50:00z",
        "2024-13-01T00:00:00Z",
        "2024-00-01T00:00:00Z",
        "2024-04-31T00:00:00Z",
        "2023-02-29T00:00:00Z",
        "2022-02-29T00:00:00Z",
        "2024-06-15T24:00:00Z",
        "2024-06-15T19:60:00Z",
        "2024-06-15T19:50:60Z",
        "2024-06-15T19:50:00.Z",
        "2024-06-15T19:50:00.1234567890Z",
        "2024-06-15T19:50:00.12aZ",
        "2024-1-23T19:50:00Z",
        "2024-06-15T19:50:00Z ",
        "２０２４-06-15T19:50:00Z",
    ] {
        assert!(
            matches!(
                TimestampUtc::new(bad),
                Err(ReviewError::InvalidTimestamp(_))
            ),
            "timestamp {bad:?} must be rejected"
        );
    }
}

#[test]
fn attribution_exposes_immutable_parts() {
    let author = Author::new("Alice").expect("author");
    let timestamp = TimestampUtc::new("2024-06-15T09:00:00Z").expect("timestamp");
    let attribution = Attribution::new(7, author.clone(), timestamp.clone());
    assert_eq!(attribution.id(), 7);
    assert_eq!(attribution.author(), &author);
    assert_eq!(attribution.timestamp_utc(), &timestamp);
    assert_eq!(attribution.author().to_string(), "Alice");
    assert_eq!(
        attribution.timestamp_utc().to_string(),
        "2024-06-15T09:00:00Z"
    );
}

#[test]
fn document_text_views_and_paragraph_bounds() {
    let document = ReviewDocument::from_paragraphs(["Alpha", "Beta"]).expect("document");
    assert_eq!(document.paragraph_count(), 2);
    assert_eq!(document.raw_text(), "Alpha\nBeta");
    assert_eq!(document.accepted_text(), "Alpha\nBeta");
    assert_eq!(document.rejected_text(), "Alpha\nBeta");
    assert_eq!(document.raw_paragraph_text(0).expect("p0"), "Alpha");
    assert_eq!(document.raw_paragraph_text(1).expect("p1"), "Beta");
    assert_eq!(
        document.raw_paragraph_text(2),
        Err(ReviewError::ParagraphOutOfRange { index: 2, count: 2 })
    );
    assert_eq!(
        ReviewDocument::from_text("bad\rtext"),
        Err(ReviewError::InvalidXmlCharacter { character: '\r' })
    );
    assert_eq!(
        ReviewDocument::from_paragraphs(["bad\u{1}"]),
        Err(ReviewError::InvalidXmlCharacter { character: '\u{1}' })
    );
}

#[test]
fn track_insertion_views_span_and_atomic_errors() {
    let mut document = ReviewDocument::from_text("abcd").expect("document");
    document
        .track_insertion(0, 2, "XY", alice(1, "2024-06-15T09:00:00Z"))
        .expect("insert");
    assert_eq!(document.raw_text(), "abXYcd");
    assert_eq!(document.accepted_text(), "abXYcd");
    assert_eq!(document.rejected_text(), "abcd");
    assert_eq!(
        document.revision_span(1).expect("span"),
        RevisionSpan {
            paragraph: 0,
            start: 2,
            end: 4
        }
    );
    let revision = document.revision(1).expect("revision");
    assert_eq!(revision.kind(), RevisionKind::Insert);
    assert_eq!(revision.author().as_str(), "Alice");
    assert_eq!(revision.timestamp_utc().as_str(), "2024-06-15T09:00:00Z");

    let before = document.clone();
    assert_eq!(
        document.track_insertion(0, 2, "", bob(2, "2024-06-15T09:01:00Z")),
        Err(ReviewError::EmptyText)
    );
    assert_eq!(document, before);
    assert_eq!(
        document.track_insertion(0, 2, "Z", alice(1, "2024-06-15T09:00:00Z")),
        Err(ReviewError::DuplicateRevisionId(1))
    );
    assert_eq!(document, before);
    assert_eq!(
        document.track_insertion(0, 99, "Z", bob(2, "2024-06-15T09:01:00Z")),
        Err(ReviewError::PositionOutOfRange {
            paragraph: 0,
            index: 99,
            count: 6
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.track_insertion(5, 0, "Z", bob(2, "2024-06-15T09:01:00Z")),
        Err(ReviewError::ParagraphOutOfRange { index: 5, count: 1 })
    );
    assert_eq!(document, before);
}

#[test]
fn track_deletion_views_span_and_atomic_errors() {
    let mut document = ReviewDocument::from_text("abcdef").expect("document");
    document
        .track_deletion(0, 1, 4, bob(10, "2024-06-15T10:00:00Z"))
        .expect("delete");
    assert_eq!(document.raw_text(), "abcdef");
    assert_eq!(document.accepted_text(), "aef");
    assert_eq!(document.rejected_text(), "abcdef");
    assert_eq!(
        document.revision_span(10).expect("span"),
        RevisionSpan {
            paragraph: 0,
            start: 1,
            end: 4
        }
    );
    assert_eq!(
        document.revision(10).expect("revision").kind(),
        RevisionKind::Delete
    );
    let before = document.clone();
    assert_eq!(
        document.track_deletion(0, 2, 2, alice(11, "2024-06-15T10:01:00Z")),
        Err(ReviewError::EmptyRange {
            paragraph: 0,
            start: 2,
            end: 2
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.track_deletion(0, 5, 2, alice(11, "2024-06-15T10:01:00Z")),
        Err(ReviewError::EmptyRange {
            paragraph: 0,
            start: 5,
            end: 2
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.track_deletion(0, 0, 7, alice(11, "2024-06-15T10:01:00Z")),
        Err(ReviewError::RangeOutOfRange {
            paragraph: 0,
            start: 0,
            end: 7,
            count: 6
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.track_deletion(0, 0, 1, bob(10, "2024-06-15T10:00:00Z")),
        Err(ReviewError::DuplicateRevisionId(10))
    );
    assert_eq!(document, before);
}

#[test]
fn insertion_strictly_inside_revision_inherits_parent_annotation() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "XY", alice(1, "2024-06-15T09:00:00Z"))
        .expect("outer");
    // Raw text: a X Y b. Inserting between X and Y is strictly inside rev 1.
    document
        .track_insertion(0, 2, "Z", alice(2, "2024-06-15T09:01:00Z"))
        .expect("nested");
    assert_eq!(document.raw_text(), "aXZYb");
    assert_eq!(
        document.revision_span(1).expect("outer span"),
        RevisionSpan {
            paragraph: 0,
            start: 1,
            end: 4
        }
    );
    assert_eq!(
        document.revision_span(2).expect("inner span"),
        RevisionSpan {
            paragraph: 0,
            start: 2,
            end: 3
        }
    );
    assert_eq!(document.accepted_text(), "aXZYb");
    assert_eq!(document.rejected_text(), "ab");

    let mut accepted_inner = document.clone();
    accepted_inner.accept_revision(2).expect("accept inner");
    assert_eq!(accepted_inner.raw_text(), "aXZYb");
    assert_eq!(accepted_inner.revision_count(), 1);
    assert_eq!(accepted_inner.revision(2), None);
    assert_eq!(accepted_inner.revision_span(1).expect("outer").end, 4);

    let mut rejected_inner = document.clone();
    rejected_inner.reject_revision(2).expect("reject inner");
    assert_eq!(rejected_inner.raw_text(), "aXYb");
    assert_eq!(rejected_inner.revision_span(1).expect("outer").end, 3);
}

#[test]
fn cross_author_insertion_inside_revision_is_rejected_atomically() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "XY", alice(1, "2024-06-15T09:00:00Z"))
        .expect("outer");
    let before = document.clone();
    assert_eq!(
        document.track_insertion(0, 2, "Z", bob(2, "2024-06-15T09:01:00Z")),
        Err(ReviewError::OverlappingRevisions {
            first: 1,
            second: 2
        })
    );
    assert_eq!(document, before);
    assert_eq!(document.revision(2), None);
    assert_eq!(document.raw_text(), "aXYb");
    assert_eq!(document.rejected_text(), "ab");

    let mut rejected = document.clone();
    rejected.reject_revision(1).expect("reject outer");
    assert_eq!(rejected.raw_text(), "ab");
    assert_eq!(rejected.revision_count(), 0);
    let mut accepted = document.clone();
    accepted.accept_revision(1).expect("accept outer");
    assert_eq!(accepted.raw_text(), "aXYb");
    assert_eq!(accepted.revision_count(), 0);
}

#[test]
fn same_author_insertion_inside_deletion_inherits_deletion_and_renders_del_text() {
    let mut document = ReviewDocument::from_text("abcd").expect("document");
    document
        .track_deletion(0, 1, 3, alice(1, "2024-06-15T09:00:00Z"))
        .expect("delete");
    document
        .track_insertion(0, 2, "X", alice(2, "2024-06-15T09:01:00Z"))
        .expect("insert inside deletion");
    assert_eq!(document.raw_text(), "abXcd");
    assert_eq!(
        document.revision_span(1).expect("deletion span"),
        RevisionSpan {
            paragraph: 0,
            start: 1,
            end: 4
        }
    );
    assert_eq!(
        document.revision_span(2).expect("insertion span"),
        RevisionSpan {
            paragraph: 0,
            start: 2,
            end: 3
        }
    );
    assert_eq!(document.accepted_text(), "ad");
    assert_eq!(document.rejected_text(), "abcd");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert!(fragments.document_xml.contains("<w:del "));
    assert!(fragments.document_xml.contains("<w:ins "));
    assert!(fragments
        .document_xml
        .contains("<w:delText xml:space=\"preserve\">X</w:delText>"));
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
}

#[test]
fn cross_author_insertion_inside_deletion_is_rejected_atomically() {
    let mut document = ReviewDocument::from_text("abcd").expect("document");
    document
        .track_deletion(0, 1, 3, alice(1, "2024-06-15T09:00:00Z"))
        .expect("delete");
    let before = document.clone();
    assert_eq!(
        document.track_insertion(0, 2, "X", bob(2, "2024-06-15T09:01:00Z")),
        Err(ReviewError::OverlappingRevisions {
            first: 1,
            second: 2
        })
    );
    assert_eq!(document, before);
    assert_eq!(document.revision(2), None);
    assert_eq!(document.raw_text(), "abcd");
    assert_eq!(document.accepted_text(), "ad");
    assert_eq!(document.rejected_text(), "abcd");

    let mut accepted = document.clone();
    accepted.accept_revision(1).expect("accept deletion");
    assert_eq!(accepted.raw_text(), "ad");
    assert_eq!(accepted.revision_count(), 0);
    let mut accept_all = document.clone();
    accept_all.accept_all();
    assert_eq!(accept_all.raw_text(), "ad");
    assert_eq!(accept_all.revision_count(), 0);
}

#[test]
fn cross_author_nested_deletion_over_pending_insertion_is_rejected_atomically() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "XY", alice(1, "2024-06-15T09:00:00Z"))
        .expect("alice insertion");
    let before = document.clone();
    assert_eq!(
        document.track_deletion(0, 0, 4, bob(2, "2024-06-15T09:01:00Z")),
        Err(ReviewError::OverlappingRevisions {
            first: 1,
            second: 2
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.revision(1).expect("alice revision").kind(),
        RevisionKind::Insert
    );
    assert_eq!(document.revision(2), None);
    assert_eq!(document.raw_text(), "aXYb");

    // A crafted document that nests Bob's deletion over Alice's pending
    // insertion must also fail closed instead of allowing an accept/reject
    // operation to orphan Alice's revision.
    let crafted = "<w:p><w:del w:id=\"2\" w:author=\"Bob\" w:date=\"2024-06-15T09:01:00Z\"><w:ins w:id=\"1\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:delText>X</w:delText></w:r></w:ins></w:del></w:p>";
    assert_eq!(
        parse(crafted, ""),
        Err(ReviewError::OverlappingRevisions {
            first: 1,
            second: 2
        })
    );
}

#[test]
fn cross_author_format_change_over_pending_insertion_is_rejected_atomically() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "XY", bob(1, "2024-06-15T09:00:00Z"))
        .expect("bob insertion");
    let before = document.clone();
    assert_eq!(
        document.track_run_format_change(0, 1, 3, "<w:b/>", alice(2, "2024-06-15T09:01:00Z")),
        Err(ReviewError::OverlappingRevisions {
            first: 1,
            second: 2
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.revision(1).expect("pending insertion").kind(),
        RevisionKind::Insert
    );
    assert_eq!(document.revision(2), None);
    assert_eq!(document.raw_text(), "aXYb");

    let mut accepted = document.clone();
    accepted.accept_revision(1).expect("accept insertion");
    assert_eq!(accepted.raw_text(), "aXYb");
    assert_eq!(accepted.run_properties_at(0, 1).expect("props"), "");
    let mut rejected = document;
    rejected.reject_revision(1).expect("reject insertion");
    assert_eq!(rejected.raw_text(), "ab");
}

#[test]
fn cross_author_deletion_over_pending_format_change_is_rejected_atomically() {
    let mut document = ReviewDocument::from_text("abc").expect("document");
    document
        .track_run_format_change(0, 0, 3, "<w:b/>", alice(1, "2024-06-15T09:00:00Z"))
        .expect("alice format");
    let before = document.clone();
    assert_eq!(
        document.track_deletion(0, 1, 3, bob(2, "2024-06-15T09:01:00Z")),
        Err(ReviewError::OverlappingRevisions {
            first: 1,
            second: 2
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.revision(1).expect("pending format").kind(),
        RevisionKind::FormatChange
    );
    assert_eq!(document.revision(2), None);
    assert_eq!(document.raw_text(), "abc");
    assert_eq!(document.run_properties_at(0, 1).expect("props"), "<w:b/>");

    let mut accepted = document.clone();
    accepted.accept_revision(1).expect("accept format");
    assert_eq!(accepted.run_properties_at(0, 1).expect("props"), "<w:b/>");
    let mut rejected = document;
    rejected.reject_revision(1).expect("reject format");
    assert_eq!(rejected.run_properties_at(0, 1).expect("props"), "");
}

#[test]
fn same_author_deletion_inside_insertion_is_nested_and_roundtrips() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "cd", alice(1, "2024-06-15T09:00:00Z"))
        .expect("insert");
    document
        .track_deletion(0, 1, 2, alice(2, "2024-06-15T09:01:00Z"))
        .expect("delete inside insertion");
    assert_eq!(document.raw_text(), "acdb");
    assert_eq!(
        document.revision_span(1).expect("insert span"),
        RevisionSpan {
            paragraph: 0,
            start: 1,
            end: 3
        }
    );
    assert_eq!(
        document.revision_span(2).expect("delete span"),
        RevisionSpan {
            paragraph: 0,
            start: 1,
            end: 2
        }
    );
    assert_eq!(document.accepted_text(), "adb");
    assert_eq!(document.rejected_text(), "ab");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert!(fragments.document_xml.contains("<w:ins "));
    assert!(fragments.document_xml.contains("<w:del "));
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
}

#[test]
fn same_author_equal_range_revisions_are_nested_and_roundtrip() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "X", alice(1, "2024-06-15T09:00:00Z"))
        .expect("insert");
    document
        .track_deletion(0, 1, 2, alice(2, "2024-06-15T09:01:00Z"))
        .expect("delete inserted text");
    assert_eq!(document.raw_text(), "aXb");
    assert_eq!(document.revision_count(), 2);
    let fragments = document.to_ooxml_fragments().expect("serialize");
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);
}

#[test]
fn crossing_revision_ranges_are_rejected_atomically() {
    let mut document = ReviewDocument::from_text("abcdef").expect("document");
    document
        .track_insertion(0, 1, "XXX", alice(1, "2024-06-15T09:00:00Z"))
        .expect("insert");
    // Raw text: a X X X b c d e f. Rev 1 covers char indices 1..4.
    // Deleting raw chars 2..5 overlaps 1..4 without containment.
    let before = document.clone();
    let error = document
        .track_deletion(0, 2, 5, bob(2, "2024-06-15T09:01:00Z"))
        .expect_err("crossing overlap must fail");
    assert_eq!(
        error,
        ReviewError::OverlappingRevisions {
            first: 1,
            second: 2
        }
    );
    assert_eq!(document, before);
    assert_eq!(document.revision_count(), 1);
}

#[test]
fn deletion_crossing_existing_deletion_is_rejected_atomically() {
    let mut document = ReviewDocument::from_text("abcdef").expect("document");
    document
        .track_deletion(0, 1, 4, alice(1, "2024-06-15T09:00:00Z"))
        .expect("delete");
    let before = document.clone();
    let error = document
        .track_deletion(0, 3, 6, bob(2, "2024-06-15T09:01:00Z"))
        .expect_err("crossing deletion must fail");
    assert_eq!(
        error,
        ReviewError::OverlappingRevisions {
            first: 1,
            second: 2
        }
    );
    assert_eq!(document, before);
}

#[test]
fn same_author_nested_deletion_ranges_are_allowed() {
    let mut document = ReviewDocument::from_text("abcdef").expect("document");
    document
        .track_deletion(0, 1, 5, alice(1, "2024-06-15T09:00:00Z"))
        .expect("outer");
    document
        .track_deletion(0, 2, 4, alice(2, "2024-06-15T09:01:00Z"))
        .expect("inner");
    assert_eq!(document.revision_count(), 2);
    let first = document.reject_revision(1).expect("reject outer deletion");
    assert_eq!(first.applied(), &[1]);
    assert_eq!(first.cascade_removed(), &[] as &[u32]);
    assert_eq!(document.raw_text(), "abcdef");
    // The inner deletion still exists and is now the only revision.
    assert_eq!(document.revision_span(2).expect("inner span").start, 2);
    document.accept_revision(2).expect("accept inner deletion");
    assert_eq!(document.raw_text(), "abef");
}

#[test]
fn accept_and_reject_single_revision_semantics() {
    let mut document = ReviewDocument::from_text("base").expect("document");
    document
        .track_insertion(0, 4, " plus", alice(1, "2024-06-15T09:00:00Z"))
        .expect("insert");
    document
        .track_deletion(0, 0, 4, bob(2, "2024-06-15T09:01:00Z"))
        .expect("delete");
    assert_eq!(document.accepted_text(), " plus");
    assert_eq!(document.rejected_text(), "base");

    let mut accept_insert = document.clone();
    let outcome = accept_insert.accept_revision(1).expect("accept insert");
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(accept_insert.raw_text(), "base plus");
    assert_eq!(accept_insert.revision_count(), 1);

    let mut reject_insert = document.clone();
    reject_insert.reject_revision(1).expect("reject insert");
    assert_eq!(reject_insert.raw_text(), "base");
    assert_eq!(reject_insert.revision_count(), 1);
    assert_eq!(
        reject_insert.revision(2).expect("delete").kind(),
        RevisionKind::Delete
    );

    let mut accept_delete = document.clone();
    accept_delete.accept_revision(2).expect("accept delete");
    assert_eq!(accept_delete.raw_text(), " plus");
    assert_eq!(accept_delete.revision_count(), 1);

    let mut reject_delete = document.clone();
    reject_delete.reject_revision(2).expect("reject delete");
    assert_eq!(reject_delete.raw_text(), "base plus");
    assert_eq!(reject_delete.revision_count(), 1);

    let before = document.clone();
    assert_eq!(
        document.accept_revision(99),
        Err(ReviewError::RevisionNotFound(99))
    );
    assert_eq!(document, before);
    assert_eq!(
        document.reject_revision(99),
        Err(ReviewError::RevisionNotFound(99))
    );
    assert_eq!(document, before);
}

#[test]
fn by_author_accept_and_reject_are_strictly_isolated() {
    let mut document = ReviewDocument::from_text("The quick fox").expect("document");
    document
        .track_insertion(0, 4, "very ", alice(1, "2024-06-15T09:00:00Z"))
        .expect("alice insert");
    document
        .track_insertion(0, 15, "brown ", bob(2, "2024-06-15T09:01:00Z"))
        .expect("bob insert");
    // Raw text: The very quick brown fox (after both insertions).
    assert_eq!(document.raw_text(), "The very quick brown fox");

    let mut accept_alice = document.clone();
    let outcome = accept_alice
        .accept_by_author(&Author::new("Alice").expect("author"))
        .expect("accept alice");
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(accept_alice.raw_text(), "The very quick brown fox");
    assert_eq!(accept_alice.revision_count(), 1);
    assert_eq!(
        accept_alice
            .revision(2)
            .expect("bob revision")
            .author()
            .as_str(),
        "Bob"
    );
    let parsed = ReviewDocument::from_ooxml_fragments(
        &accept_alice.to_ooxml_fragments().expect("serialize"),
    )
    .expect("parse");
    assert_eq!(parsed, accept_alice);

    let mut reject_alice = document.clone();
    let outcome = reject_alice
        .reject_by_author(&Author::new("Alice").expect("author"))
        .expect("reject alice");
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(reject_alice.raw_text(), "The quick brown fox");
    assert_eq!(reject_alice.revision_count(), 1);
    assert_eq!(reject_alice.accepted_text(), "The quick brown fox");
    assert_eq!(reject_alice.rejected_text(), "The quick fox");

    let mut accept_bob = document.clone();
    accept_bob
        .accept_by_author(&Author::new("Bob").expect("author"))
        .expect("accept bob");
    assert_eq!(accept_bob.revision_count(), 1);
    assert_eq!(accept_bob.revision(1).expect("alice revision").id(), 1);

    let before = document.clone();
    let outcome = document
        .accept_by_author(&Author::new("Nobody").expect("author"))
        .expect("no-op");
    assert!(outcome.is_empty());
    assert_eq!(document, before);
}

#[test]
fn reject_by_author_keeps_other_authors_disjoint_revisions() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "XY", alice(1, "2024-06-15T09:00:00Z"))
        .expect("alice insert");
    let before_deletion = document.clone();
    assert_eq!(
        document.track_deletion(0, 1, 2, bob(2, "2024-06-15T09:01:00Z")),
        Err(ReviewError::OverlappingRevisions {
            first: 1,
            second: 2
        })
    );
    assert_eq!(document, before_deletion);
    document
        .track_insertion(0, 0, "P", alice(3, "2024-06-15T09:02:00Z"))
        .expect("alice separate insert");
    assert_eq!(document.raw_text(), "PaXYb");
    let outcome = document
        .reject_by_author(&Author::new("Alice").expect("author"))
        .expect("reject alice");
    assert_eq!(outcome.applied(), &[1, 3]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(document.raw_text(), "ab");
    assert_eq!(document.revision_count(), 0);
}

#[test]
fn by_author_same_author_nested_revisions_are_all_applied_without_false_cascade() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "XY", alice(1, "2024-06-15T09:00:00Z"))
        .expect("outer insert");
    document
        .track_insertion(0, 2, "Z", alice(2, "2024-06-15T09:01:00Z"))
        .expect("inner insert");
    let mut rejected = document.clone();
    let outcome = rejected
        .reject_by_author(&Author::new("Alice").expect("author"))
        .expect("reject Alice");
    assert_eq!(outcome.applied(), &[1, 2]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(rejected.raw_text(), "ab");
    assert_eq!(rejected.revision_count(), 0);

    let mut accepted = document.clone();
    let outcome = accepted
        .accept_by_author(&Author::new("Alice").expect("author"))
        .expect("accept Alice");
    assert_eq!(outcome.applied(), &[1, 2]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(accepted.raw_text(), "aXZYb");
    assert_eq!(accepted.revision_count(), 0);
}

#[test]
fn cascading_accept_same_author_deletion_removes_nested_insertion_and_reports_it() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "X", alice(1, "2024-06-15T09:00:00Z"))
        .expect("insert");
    document
        .track_deletion(0, 1, 2, alice(2, "2024-06-15T09:01:00Z"))
        .expect("delete inserted text");
    let outcome = document.accept_revision(2).expect("accept deletion");
    assert_eq!(outcome.applied(), &[2]);
    assert_eq!(outcome.cascade_removed(), &[1]);
    assert_eq!(document.raw_text(), "ab");
    assert_eq!(document.revision_count(), 0);
    assert_eq!(document.accepted_text(), "ab");
}

#[test]
fn reject_outer_same_author_insertion_removes_nested_revisions() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "XY", alice(1, "2024-06-15T09:00:00Z"))
        .expect("outer");
    document
        .track_deletion(0, 1, 2, alice(2, "2024-06-15T09:01:00Z"))
        .expect("delete inserted text");
    let outcome = document.reject_revision(1).expect("reject outer");
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(outcome.cascade_removed(), &[2]);
    assert_eq!(document.raw_text(), "ab");
    assert_eq!(document.revision_count(), 0);
}

#[test]
fn accept_all_and_reject_all_produce_clean_text_and_preserve_comments() {
    let mut document = ReviewDocument::from_text("contract terms").expect("document");
    let (start, end) = char_range("contract terms", "terms");
    document
        .add_comment(
            alice(1, "2024-06-15T09:00:00Z"),
            "Clarify scope.",
            0,
            start,
            end,
        )
        .expect("comment");
    document
        .track_insertion(0, 9, "fair ", bob(2, "2024-06-15T09:01:00Z"))
        .expect("insert");
    document
        .track_deletion(0, 0, 8, alice(3, "2024-06-15T09:02:00Z"))
        .expect("delete");
    let accepted_preview = document.accepted_text();
    let rejected_preview = document.rejected_text();
    assert_eq!(accepted_preview, " fair terms");
    assert_eq!(rejected_preview, "contract terms");

    let mut accepted = document.clone();
    let outcome = accepted.accept_all();
    assert_eq!(outcome.applied(), &[2, 3]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(accepted.raw_text(), accepted_preview);
    assert_eq!(accepted.accepted_text(), accepted_preview);
    assert_eq!(accepted.rejected_text(), accepted_preview);
    assert_eq!(accepted.revision_count(), 0);
    assert_eq!(accepted.comment_count(), 1);
    assert_eq!(accepted.comment_anchor_text(1).expect("anchor"), "terms");
    let accepted_fragments = accepted.to_ooxml_fragments().expect("serialize");
    assert!(!accepted_fragments.document_xml.contains("<w:ins"));
    assert!(!accepted_fragments.document_xml.contains("<w:del"));
    assert!(accepted_fragments
        .document_xml
        .contains("<w:commentRangeStart"));
    let parsed = ReviewDocument::from_ooxml_fragments(&accepted_fragments).expect("parse");
    assert_eq!(parsed, accepted);

    let mut rejected = document.clone();
    let outcome = rejected.reject_all();
    assert_eq!(outcome.applied(), &[2, 3]);
    assert_eq!(rejected.raw_text(), rejected_preview);
    assert_eq!(rejected.revision_count(), 0);
    assert_eq!(rejected.comment_count(), 1);
    assert_eq!(rejected.comment_anchor_text(1).expect("anchor"), "terms");
    let rejected_fragments = rejected.to_ooxml_fragments().expect("serialize");
    assert!(!rejected_fragments.document_xml.contains("<w:ins"));
    assert!(!rejected_fragments.document_xml.contains("<w:del"));
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&rejected_fragments).expect("parse"),
        rejected
    );
}

#[test]
fn comments_anchor_threads_resolution_and_deletion() {
    let mut document =
        ReviewDocument::from_text("The Supplier shall deliver the Goods.").expect("document");
    let goods = char_range("The Supplier shall deliver the Goods.", "Goods");
    let supplier = char_range("The Supplier shall deliver the Goods.", "Supplier");
    let deliver = char_range("The Supplier shall deliver the Goods.", "deliver");
    document
        .add_comment(
            alice(1, "2024-06-15T09:00:00Z"),
            "Define Goods.",
            0,
            goods.0,
            goods.1,
        )
        .expect("comment 1");
    document
        .add_comment(
            alice(2, "2024-06-15T09:01:00Z"),
            "Which Supplier?",
            0,
            supplier.0,
            supplier.1,
        )
        .expect("comment 2");
    document
        .add_comment(
            alice(3, "2024-06-15T09:02:00Z"),
            "Deliver how?",
            0,
            deliver.0,
            deliver.1,
        )
        .expect("comment 3");
    document
        .reply_to_comment(1, bob(4, "2024-06-15T10:00:00Z"), "Section 1.1 defines it.")
        .expect("reply 4");
    document
        .reply_to_comment(4, alice(5, "2024-06-15T10:01:00Z"), "Confirmed.")
        .expect("reply 5");
    assert_eq!(document.comment_count(), 5);
    assert_eq!(
        document
            .comments()
            .map(|comment| comment.id())
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5]
    );
    assert_eq!(
        document
            .replies(1)
            .expect("replies")
            .iter()
            .map(|comment| comment.id())
            .collect::<Vec<_>>(),
        vec![4]
    );
    assert_eq!(
        document
            .replies(4)
            .expect("replies")
            .iter()
            .map(|comment| comment.id())
            .collect::<Vec<_>>(),
        vec![5]
    );
    assert_eq!(
        document
            .thread(4)
            .expect("thread")
            .iter()
            .map(|comment| comment.id())
            .collect::<Vec<_>>(),
        vec![1, 4, 5]
    );
    for id in [1, 4, 5] {
        assert_eq!(document.comment_anchor(id).expect("anchor").paragraph, 0);
        assert_eq!(
            document.comment_anchor_text(id).expect("anchor text"),
            "Goods"
        );
    }
    assert_eq!(
        document.comment_anchor_text(2).expect("anchor text"),
        "Supplier"
    );
    assert_eq!(
        document.comment_anchor_text(3).expect("anchor text"),
        "deliver"
    );
    assert_eq!(
        document.comment(4).expect("reply").timestamp_utc().as_str(),
        "2024-06-15T10:00:00Z"
    );
    assert_eq!(document.comment(4).expect("reply").parent_id(), Some(1));
    assert_eq!(
        document.comment(4).expect("reply").body(),
        "Section 1.1 defines it."
    );
    assert_eq!(document.comment(4).expect("reply").author().as_str(), "Bob");

    document.resolve_comment(5).expect("resolve via reply");
    for id in [1, 4, 5] {
        assert!(document.comment(id).expect("comment").is_resolved());
    }
    assert!(!document.comment(2).expect("comment").is_resolved());
    assert!(!document.comment(3).expect("comment").is_resolved());

    document.reopen_comment(1).expect("reopen root");
    for id in [1, 4, 5] {
        assert!(!document.comment(id).expect("comment").is_resolved());
    }

    // Adding a reply to a resolved thread inherits the resolved state so the
    // thread stays internally consistent.
    document.resolve_comment(1).expect("resolve again");
    document
        .reply_to_comment(1, bob(6, "2024-06-15T10:02:00Z"), "Noted.")
        .expect("reply to resolved");
    assert!(document.comment(6).expect("reply").is_resolved());

    let deleted = document.delete_comment(4).expect("delete subtree");
    assert_eq!(deleted, vec![4, 5]);
    assert_eq!(
        document
            .comments()
            .map(|comment| comment.id())
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 6]
    );
    assert_eq!(document.comment_anchor_text(1).expect("anchor"), "Goods");

    let deleted = document.delete_comment(1).expect("delete root thread");
    assert_eq!(deleted, vec![1, 6]);
    assert_eq!(
        document
            .comments()
            .map(|comment| comment.id())
            .collect::<Vec<_>>(),
        vec![2, 3]
    );
    assert_eq!(document.comment_anchor_text(2).expect("anchor"), "Supplier");
    assert_eq!(document.comment_anchor_text(3).expect("anchor"), "deliver");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert!(fragments
        .document_xml
        .contains("<w:commentRangeStart w:id=\"2\""));
    assert!(!fragments.document_xml.contains("w:id=\"1\""));
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&fragments).expect("parse"),
        document
    );
}

#[test]
fn comment_marker_inside_revision_wrapper_roundtrips_and_delete_keeps_revision() {
    let mut document = ReviewDocument::from_text("abcdef").expect("document");
    document
        .track_insertion(0, 2, "XYZ", alice(1, "2024-06-15T09:00:00Z"))
        .expect("insert");
    // Raw text: abXYZcdef. Anchor "YZcd" starts inside the insertion wrapper
    // and ends outside it.
    let (start, end) = char_range("abXYZcdef", "YZcd");
    document
        .add_comment(
            bob(2, "2024-06-15T09:01:00Z"),
            "Spans insertion boundary.",
            0,
            start,
            end,
        )
        .expect("comment");
    assert_eq!(document.comment_anchor_text(2).expect("anchor"), "YZcd");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert!(fragments.document_xml.contains(
        "<w:ins w:id=\"1\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t xml:space=\"preserve\">X</w:t></w:r><w:commentRangeStart w:id=\"2\"/>"
    ));
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);
    let mut without_comment = parsed;
    let deleted = without_comment.delete_comment(2).expect("delete comment");
    assert_eq!(deleted, vec![2]);
    assert_eq!(without_comment.comment_count(), 0);
    assert_eq!(without_comment.revision_count(), 1);
    assert_eq!(without_comment.revision_span(1).expect("span").start, 2);
    let clean = without_comment
        .to_ooxml_fragments()
        .expect("serialize clean");
    assert!(!clean.document_xml.contains("w:commentRange"));
    assert!(clean.document_xml.contains("<w:ins w:id=\"1\""));
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&clean).expect("parse clean"),
        without_comment
    );
}

#[test]
fn deleting_all_anchored_text_collapses_comment_range_and_roundtrips() {
    let mut document = ReviewDocument::from_text("abc").expect("document");
    document
        .add_comment(alice(1, "2024-06-15T09:00:00Z"), "whole paragraph", 0, 0, 3)
        .expect("comment");
    document
        .track_deletion(0, 0, 3, bob(2, "2024-06-15T09:01:00Z"))
        .expect("delete");
    document.accept_revision(2).expect("accept deletion");
    assert_eq!(document.raw_text(), "");
    assert_eq!(
        document.comment_anchor(1).expect("anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 0,
            end: 0
        }
    );
    assert_eq!(document.comment_anchor_text(1).expect("anchor text"), "");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);
}

#[test]
fn comment_creation_validation_is_atomic() {
    let mut document = ReviewDocument::from_text("hello").expect("document");
    let before = document.clone();
    assert_eq!(
        document.add_comment(alice(1, "2024-06-15T09:00:00Z"), "", 0, 0, 5),
        Err(ReviewError::EmptyCommentBody)
    );
    assert_eq!(document, before);
    assert_eq!(
        document.add_comment(alice(1, "2024-06-15T09:00:00Z"), "x", 0, 3, 3),
        Err(ReviewError::EmptyRange {
            paragraph: 0,
            start: 3,
            end: 3
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.add_comment(alice(1, "2024-06-15T09:00:00Z"), "x", 0, 0, 9),
        Err(ReviewError::RangeOutOfRange {
            paragraph: 0,
            start: 0,
            end: 9,
            count: 5
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.add_comment(alice(1, "2024-06-15T09:00:00Z"), "x", 4, 0, 1),
        Err(ReviewError::ParagraphOutOfRange { index: 4, count: 1 })
    );
    assert_eq!(document, before);
    document
        .add_comment(alice(1, "2024-06-15T09:00:00Z"), "ok", 0, 0, 1)
        .expect("comment");
    let with_comment = document.clone();
    assert_eq!(
        document.add_comment(alice(1, "2024-06-15T09:01:00Z"), "dup", 0, 0, 1),
        Err(ReviewError::DuplicateCommentId(1))
    );
    assert_eq!(document, with_comment);
    assert_eq!(
        document.reply_to_comment(9, bob(2, "2024-06-15T09:01:00Z"), "orphan"),
        Err(ReviewError::CommentNotFound(9))
    );
    assert_eq!(document, with_comment);
    assert_eq!(
        document.reply_to_comment(1, bob(2, "2024-06-15T09:01:00Z"), ""),
        Err(ReviewError::EmptyCommentBody)
    );
    assert_eq!(document, with_comment);
    assert_eq!(
        document.reply_to_comment(1, alice(1, "2024-06-15T09:01:00Z"), "dup"),
        Err(ReviewError::DuplicateCommentId(1))
    );
    assert_eq!(document, with_comment);
    assert_eq!(
        document.resolve_comment(99),
        Err(ReviewError::CommentNotFound(99))
    );
    assert_eq!(document, with_comment);
    assert_eq!(
        document.delete_comment(99),
        Err(ReviewError::CommentNotFound(99))
    );
    assert_eq!(document, with_comment);
}

#[test]
fn comment_markers_survive_revisions_and_sibling_comment_anchor_is_untouched() {
    let mut document = ReviewDocument::from_text("keep delete keep").expect("document");
    let deleted = char_range("keep delete keep", "delete");
    // Second occurrence of "keep".
    let second_start = deleted.1 + 1;
    assert_eq!(&document.raw_text()[second_start..second_start + 4], "keep");
    document
        .add_comment(
            alice(1, "2024-06-15T09:00:00Z"),
            "Question the deletion.",
            0,
            deleted.0,
            deleted.1,
        )
        .expect("comment on deleted text");
    document
        .add_comment(
            alice(2, "2024-06-15T09:01:00Z"),
            "Keep this.",
            0,
            second_start,
            second_start + 4,
        )
        .expect("sibling comment");
    document
        .track_deletion(0, deleted.0, deleted.1, bob(3, "2024-06-15T09:02:00Z"))
        .expect("delete");
    document.accept_revision(3).expect("accept deletion");
    assert_eq!(document.raw_text(), "keep  keep");
    assert_eq!(document.comment_count(), 2);
    assert_eq!(
        document.comment_anchor_text(1).expect("collapsed anchor"),
        ""
    );
    let anchor_2 = document.comment_anchor(2).expect("sibling anchor");
    assert_eq!(anchor_2.end - anchor_2.start, 4);
    assert_eq!(
        document.comment_anchor_text(2).expect("sibling text"),
        "keep"
    );
    let fragments = document.to_ooxml_fragments().expect("serialize");
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert_eq!(parsed.comment_count(), 2);
}

#[test]
fn insertion_between_adjacent_comments_stays_outside_both_anchors() {
    let mut document = ReviewDocument::from_text("alpha beta").expect("document");
    document
        .add_comment(alice(1, "2024-06-15T09:00:00Z"), "first", 0, 0, 6)
        .expect("comment 1");
    document
        .add_comment(alice(2, "2024-06-15T09:00:00Z"), "second", 0, 6, 10)
        .expect("comment 2");
    assert_eq!(document.comment_anchor_text(1).expect("anchor 1"), "alpha ");
    assert_eq!(document.comment_anchor_text(2).expect("anchor 2"), "beta");

    document
        .track_insertion(0, 6, "mid ", bob(3, "2024-06-15T09:01:00Z"))
        .expect("insert");
    document.validate().expect("valid pending insertion");
    assert_eq!(document.raw_text(), "alpha mid beta");
    assert_eq!(document.comment_anchor_text(1).expect("anchor 1"), "alpha ");
    assert_eq!(document.comment_anchor_text(2).expect("anchor 2"), "beta");
    let pending_fragments = document.to_ooxml_fragments().expect("serialize pending");
    let reparsed_pending =
        ReviewDocument::from_ooxml_fragments(&pending_fragments).expect("reparse pending");
    assert_eq!(reparsed_pending, document);
    assert_eq!(
        reparsed_pending.comment_anchor_text(2).expect("anchor 2"),
        "beta"
    );

    let mut accepted = document.clone();
    accepted.accept_revision(3).expect("accept insertion");
    accepted.validate().expect("valid accepted insertion");
    assert_eq!(accepted.raw_text(), "alpha mid beta");
    assert_eq!(accepted.comment_anchor_text(1).expect("anchor 1"), "alpha ");
    assert_eq!(accepted.comment_anchor_text(2).expect("anchor 2"), "beta");
    let fragments = accepted.to_ooxml_fragments().expect("serialize accepted");
    let reparsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse accepted");
    assert_eq!(reparsed, accepted);
    assert_eq!(reparsed.comment_anchor_text(1).expect("anchor 1"), "alpha ");
    assert_eq!(reparsed.comment_anchor_text(2).expect("anchor 2"), "beta");
}

#[test]
fn insertion_at_zero_boundary_stays_outside_comment_anchor() {
    let mut document = ReviewDocument::from_text("abcde").expect("document");
    document
        .add_comment(alice(1, "2024-06-15T09:00:00Z"), "all", 0, 0, 5)
        .expect("comment");
    document
        .track_insertion(0, 0, "XY", bob(2, "2024-06-15T09:01:00Z"))
        .expect("insert at start");
    assert_eq!(document.raw_text(), "XYabcde");
    assert_eq!(document.comment_anchor_text(1).expect("anchor"), "abcde");

    let mut accepted = document.clone();
    accepted.accept_revision(2).expect("accept insertion");
    accepted.validate().expect("valid accepted insertion");
    assert_eq!(accepted.raw_text(), "XYabcde");
    assert_eq!(accepted.comment_anchor_text(1).expect("anchor"), "abcde");
    assert_eq!(
        accepted.comment_anchor(1).expect("anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 2,
            end: 7
        }
    );
}

#[test]
fn insertion_after_collapsed_sibling_comment_stays_outside_both_comments() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .add_comment(alice(1, "2024-06-15T09:00:00Z"), "collapsed", 0, 0, 1)
        .expect("comment 1");
    document
        .add_comment(bob(2, "2024-06-15T09:01:00Z"), "sibling", 0, 1, 2)
        .expect("comment 2");
    document
        .track_deletion(0, 0, 1, alice(3, "2024-06-15T09:02:00Z"))
        .expect("delete a");
    document.accept_revision(3).expect("accept deletion");
    assert_eq!(document.raw_text(), "b");
    assert_eq!(document.comment_anchor_text(1).expect("collapsed"), "");
    assert_eq!(document.comment_anchor_text(2).expect("sibling"), "b");

    document
        .track_insertion(0, 0, "X", alice(4, "2024-06-15T09:03:00Z"))
        .expect("insert");
    document.validate().expect("valid pending insertion");
    assert_eq!(document.raw_text(), "Xb");
    assert_eq!(document.comment_anchor_text(1).expect("collapsed"), "");
    assert_eq!(document.comment_anchor_text(2).expect("sibling"), "b");

    let mut accepted = document.clone();
    accepted.accept_revision(4).expect("accept insertion");
    accepted.validate().expect("valid accepted insertion");
    assert_eq!(accepted.raw_text(), "Xb");
    assert_eq!(accepted.comment_anchor_text(1).expect("collapsed"), "");
    assert_eq!(accepted.comment_anchor_text(2).expect("sibling"), "b");
    let fragments = accepted.to_ooxml_fragments().expect("serialize accepted");
    let reparsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse accepted");
    assert_eq!(reparsed, accepted);
    assert_eq!(reparsed.comment_anchor_text(1).expect("collapsed"), "");
    assert_eq!(reparsed.comment_anchor_text(2).expect("sibling"), "b");
}

#[test]
fn insertion_strictly_inside_comment_anchor_stays_inside_comment() {
    let mut document = ReviewDocument::from_text("abcde").expect("document");
    document
        .add_comment(alice(1, "2024-06-15T09:00:00Z"), "all", 0, 0, 5)
        .expect("comment");
    document
        .track_insertion(0, 1, "XYZ", bob(2, "2024-06-15T09:01:00Z"))
        .expect("insert inside");
    assert_eq!(document.raw_text(), "aXYZbcde");
    assert_eq!(document.comment_anchor_text(1).expect("anchor"), "aXYZbcde");
    assert_eq!(
        document.revision_span(2).expect("span"),
        RevisionSpan {
            paragraph: 0,
            start: 1,
            end: 4
        }
    );

    let mut accepted = document.clone();
    accepted.accept_revision(2).expect("accept insertion");
    accepted.validate().expect("valid accepted insertion");
    assert_eq!(accepted.raw_text(), "aXYZbcde");
    assert_eq!(accepted.comment_anchor_text(1).expect("anchor"), "aXYZbcde");
}

#[test]
fn overlapping_and_nested_comments_roundtrip() {
    let mut document = ReviewDocument::from_text("abcdef").expect("document");
    document
        .add_comment(alice(1, "2024-06-15T09:00:00Z"), "first", 0, 0, 4)
        .expect("c1");
    document
        .add_comment(bob(2, "2024-06-15T09:01:00Z"), "second", 0, 1, 3)
        .expect("c2");
    document
        .add_comment(alice(3, "2024-06-15T09:02:00Z"), "third", 0, 2, 6)
        .expect("c3");
    assert_eq!(document.comment_anchor_text(1).expect("c1"), "abcd");
    assert_eq!(document.comment_anchor_text(2).expect("c2"), "bc");
    assert_eq!(document.comment_anchor_text(3).expect("c3"), "cdef");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);
}

#[test]
fn ooxml_serialization_is_deterministic_and_escapes_xml() {
    let mut document =
        ReviewDocument::from_paragraphs(["Café & <tag> \"quoted\" 合同", "second paragraph"])
            .expect("document");
    document
        .add_comment(
            attr(1, "A & B <\"'>", "2024-06-15T09:00:00Z"),
            "Line 1 & <not a tag>\nLine 2 \"quoted\"",
            0,
            0,
            4,
        )
        .expect("comment");
    document
        .reply_to_comment(
            1,
            attr(2, "审阅者 & Co", "2024-06-15T09:01:00Z"),
            "Reply <ok>",
        )
        .expect("reply");
    document
        .track_insertion(
            1,
            6,
            " & <inserted>",
            attr(3, "A & B", "2024-06-15T09:02:00Z"),
        )
        .expect("insert");
    document
        .track_deletion(1, 0, 6, attr(4, "审阅者 & Co", "2024-06-15T09:03:00Z"))
        .expect("delete");
    document.resolve_comment(1).expect("resolve");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert!(fragments.document_xml.contains("Café"));
    assert!(fragments
        .document_xml
        .contains("&amp; &lt;tag&gt; \"quoted\" 合同"));
    assert!(fragments.document_xml.contains("&amp; &lt;inserted&gt;"));
    assert!(fragments
        .comments_xml
        .contains("w:author=\"A &amp; B &lt;&quot;&apos;&gt;\""));
    assert!(fragments
        .comments_xml
        .contains("Line 1 &amp; &lt;not a tag&gt;"));
    assert!(fragments.comments_xml.contains("Line 2 \"quoted\""));
    assert!(!fragments.comments_xml.contains("w:parent"));
    assert!(!fragments.comments_xml.contains("w:resolved"));
    assert!(fragments.comments_xml.contains("w14:paraId=\""));
    assert!(fragments.comments_extended_xml.contains("<w15:commentEx "));
    assert!(fragments
        .comments_extended_xml
        .contains("w15:paraIdParent=\""));
    assert!(fragments.comments_extended_xml.contains("w15:done=\"1\""));
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert_eq!(
        parsed.comment(1).expect("comment").body(),
        "Line 1 & <not a tag>\nLine 2 \"quoted\""
    );
    assert_eq!(
        parsed.revision(3).expect("revision").author().as_str(),
        "A & B"
    );
}

#[test]
fn empty_fragments_are_canonical() {
    let document = ReviewDocument::empty();
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert_eq!(
        fragments.document_xml,
        format!("<w:body xmlns:w=\"{WML_NS}\"></w:body>")
    );
    assert_eq!(
        fragments.comments_xml,
        format!("<w:comments xmlns:w=\"{WML_NS}\" xmlns:w14=\"{W14}\"></w:comments>")
    );
    assert_eq!(
        fragments.comments_extended_xml,
        format!("<w15:commentsEx xmlns:w15=\"{W15}\"></w15:commentsEx>")
    );
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&fragments).expect("parse"),
        document
    );
}

fn parse(doc_body: &str, comments_body: &str) -> Result<ReviewDocument, ReviewError> {
    parse_with_extended(doc_body, comments_body, "")
}

fn parse_with_extended(
    doc_body: &str,
    comments_body: &str,
    comments_extended_body: &str,
) -> Result<ReviewDocument, ReviewError> {
    let document_xml = if doc_body.starts_with("<w:body") {
        doc_body.to_string()
    } else {
        format!("{DOC_OPEN}{doc_body}</w:body>")
    };
    let comments_xml = if comments_body.starts_with("<w:comments") {
        comments_body.to_string()
    } else {
        format!("{COMMENTS_OPEN}{comments_body}</w:comments>")
    };
    let comments_extended_xml = if comments_extended_body.is_empty() {
        String::new()
    } else if comments_extended_body.starts_with("<w15:commentsEx") {
        comments_extended_body.to_string()
    } else {
        format!("{COMMENTS_EX_OPEN}{comments_extended_body}</w15:commentsEx>")
    };
    ReviewDocument::from_ooxml_with_extended(&document_xml, &comments_xml, &comments_extended_xml)
}

#[test]
fn run_controls_and_adjacent_text_roundtrip() -> Result<(), ReviewError> {
    for (content, expected_text, canonical_content) in [
        ("<w:tab/>", "\t", "<w:tab/>"),
        ("<w:br/>", "\n", "<w:br/>"),
        (
            "<w:t>ok</w:t><w:t>second</w:t>",
            "oksecond",
            r#"<w:t xml:space="preserve">oksecond</w:t>"#,
        ),
    ] {
        let document = parse(&format!("<w:p><w:r>{content}</w:r></w:p>"), "")?;
        assert_eq!(document.raw_text(), expected_text);
        let fragments = document.to_ooxml_fragments()?;
        assert_eq!(
            fragments.document_xml,
            format!("{DOC_OPEN}<w:p><w:r>{canonical_content}</w:r></w:p></w:body>")
        );
        assert_eq!(ReviewDocument::from_ooxml_fragments(&fragments)?, document);
    }
    Ok(())
}

#[test]
fn parser_rejects_malformed_xml_and_unsupported_elements() {
    assert!(matches!(
        ReviewDocument::from_ooxml("<w:body>", &format!("{COMMENTS_OPEN}</w:comments>")),
        Err(ReviewError::MalformedXml {
            fragment: "document",
            ..
        })
    ));
    assert!(matches!(
        ReviewDocument::from_ooxml(&format!("{DOC_OPEN}</w:body>"), "<w:comments>"),
        Err(ReviewError::MalformedXml {
            fragment: "comments",
            ..
        })
    ));
    assert!(matches!(
        parse("<w:p><w:t>no run</w:t></w:p>", ""),
        Err(ReviewError::UnsupportedElement(_))
    ));
    assert!(matches!(
        parse("<w:p><w:r><w:t>ok</w:t><w:drawing/></w:r></w:p>", ""),
        Err(ReviewError::UnsupportedElement(_))
    ));
    assert!(matches!(
        parse("<w:p><w:r><w:t>ok<w:tab/></w:t></w:r></w:p>", ""),
        Err(ReviewError::MalformedDocument(_))
    ));
    assert!(matches!(
        parse("<w:p>text</w:p>", ""),
        Err(ReviewError::MalformedDocument(_))
    ));
    assert!(matches!(
        parse("<w:tbl/>", ""),
        Err(ReviewError::UnsupportedElement(_))
    ));
    assert!(matches!(
        parse("<w:p><w:r><w:t>ok</w:t></w:r></w:p>", "<w:comment/>"),
        Err(ReviewError::MalformedComments(_))
    ));
    assert!(matches!(
        parse(
            "<w:p/>",
            "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:p/></w:comment>"
        ),
        Err(ReviewError::MalformedComments(_))
    ));
    // DTDs are rejected by the parser.
    assert!(matches!(
        ReviewDocument::from_ooxml(
            "<!DOCTYPE w:body [<!ENTITY x \"y\">]><w:body xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"/>",
            &format!("{COMMENTS_OPEN}</w:comments>")
        ),
        Err(ReviewError::MalformedXml {
            fragment: "document",
            ..
        })
    ));
}

#[test]
fn parser_rejects_revision_errors_and_never_drops_revisions() {
    let comments = "";
    let valid = "<w:p><w:r><w:t>a</w:t></w:r><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>b</w:t></w:r></w:ins></w:p>";
    assert_eq!(parse(valid, comments).expect("valid").revision_count(), 1);
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:author=\"A\"><w:r><w:t>b</w:t></w:r></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::MalformedDocument(_))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>b</w:t></w:r></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::MalformedDocument(_))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"x\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>b</w:t></w:r></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::MalformedDocument(_))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:author=\"\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>b</w:t></w:r></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::InvalidAuthor(_))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15\"><w:r><w:t>b</w:t></w:r></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::InvalidTimestamp(_))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/></w:p>",
            comments
        ),
        Err(ReviewError::EmptyRevision(1))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:commentRangeStart w:id=\"9\"/></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::EmptyRevision(1))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>b</w:t></w:r></w:ins><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>c</w:t></w:r></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::DuplicateRevisionId(1))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:del w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>b</w:t></w:r></w:del></w:p>",
            comments
        ),
        Err(ReviewError::MalformedDocument(_))
    ));
    assert!(matches!(
        parse("<w:p><w:r><w:delText>b</w:delText></w:r></w:p>", comments),
        Err(ReviewError::MalformedDocument(_))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\" w:extra=\"x\"><w:r><w:t>b</w:t></w:r></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::MalformedDocument(_))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>b</w:t></w:r><w:move/></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::UnsupportedElement(_))
    ));
}

#[test]
fn parser_rejects_comment_marker_and_reference_errors() {
    let comment1 = "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:p w14:paraId=\"11111111\"><w:r><w:t>note</w:t></w:r></w:p></w:comment>";
    let reply1 = "<w:comment w:id=\"2\" w:author=\"B\" w:date=\"2024-06-15T09:01:00Z\"><w:p w14:paraId=\"22222222\"><w:r><w:t>reply</w:t></w:r></w:p></w:comment>";
    let reply_ext =
        "<w15:commentEx w15:paraId=\"22222222\" w15:paraIdParent=\"11111111\" w15:done=\"0\"/>";
    let markers = "<w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r>";
    let parsed = parse(&format!("<w:p>{markers}</w:p>"), comment1).expect("valid comment");
    assert_eq!(parsed.comment_anchor_text(1).expect("anchor"), "a");

    assert!(matches!(
        parse(
            "<w:p><w:commentRangeStart w:id=\"9\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"9\"/><w:r><w:commentReference w:id=\"9\"/></w:r></w:p>",
            comment1
        ),
        Err(ReviewError::UnknownCommentReference(9))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/></w:p>",
            comment1
        ),
        Err(ReviewError::MissingCommentReference(1))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r><w:r><w:commentReference w:id=\"1\"/></w:r></w:p>",
            comment1
        ),
        Err(ReviewError::DuplicateCommentReference(1))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/></w:p>",
            comment1
        ),
        Err(ReviewError::MissingCommentReference(1))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/></w:p>",
            comment1
        ),
        Err(ReviewError::CommentReferenceMisplaced(1))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r></w:p>",
            comment1
        ),
        Err(ReviewError::MissingCommentRangeEnd(1))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:commentRangeEnd w:id=\"1\"/><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:r><w:commentReference w:id=\"1\"/></w:r></w:p>",
            comment1
        ),
        Err(ReviewError::CommentRangeOutOfOrder(1))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r></w:p>",
            &format!("{COMMENTS_OPEN}{comment1}</w:comments>{COMMENTS_OPEN}{comment1}</w:comments>")
        ),
        Err(ReviewError::MalformedXml { .. })
    ));
    assert!(parse(
        "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r></w:p>",
        &format!("{COMMENTS_OPEN}{comment1}</w:comments>")
    )
    .is_ok());
    // Missing start with end+reference present.
    assert!(matches!(
        parse(
            "<w:p><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r></w:p>",
            comment1
        ),
        Err(ReviewError::MissingCommentRangeStart(1))
    ));
    // Duplicate start/end.
    assert!(matches!(
        parse(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r></w:p>",
            comment1
        ),
        Err(ReviewError::DuplicateCommentRangeStart(1))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r></w:p>",
            comment1
        ),
        Err(ReviewError::DuplicateCommentRangeEnd(1))
    ));
    // Range across paragraphs.
    assert!(matches!(
        parse(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r></w:p><w:p><w:r><w:t>b</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r></w:p>",
            comment1
        ),
        Err(ReviewError::CommentRangeAcrossParagraphs(1))
    ));
    // Replies must not own range markers, but they must have a
    // commentReference anchored after the thread's root range end.
    assert!(matches!(
        parse_with_extended(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r><w:commentRangeStart w:id=\"2\"/><w:commentRangeEnd w:id=\"2\"/></w:p>",
            &format!("{comment1}{reply1}"),
            reply_ext
        ),
        Err(ReviewError::UnexpectedCommentMarker(2))
    ));
    let with_reply_reference = "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r><w:r><w:commentReference w:id=\"2\"/></w:r></w:p>";
    let parsed = parse_with_extended(
        with_reply_reference,
        &format!("{comment1}{reply1}"),
        reply_ext,
    )
    .expect("reply commentReference accepted");
    assert_eq!(parsed.comment(2).expect("reply").parent_id(), Some(1));
    assert!(matches!(
        parse_with_extended(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r><w:r><w:commentReference w:id=\"2\"/></w:r><w:r><w:commentReference w:id=\"2\"/></w:r></w:p>",
            &format!("{comment1}{reply1}"),
            reply_ext
        ),
        Err(ReviewError::DuplicateCommentReference(2))
    ));
    assert!(matches!(
        parse_with_extended(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r></w:p>",
            &format!("{comment1}{reply1}"),
            reply_ext
        ),
        Err(ReviewError::MissingCommentReference(2))
    ));
    assert!(matches!(
        parse_with_extended(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r><w:r><w:commentReference w:id=\"3\"/></w:r></w:p>",
            &format!("{comment1}{reply1}"),
            reply_ext
        ),
        Err(ReviewError::UnknownCommentReference(3))
    ));
    assert!(matches!(
        parse_with_extended(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:r><w:commentReference w:id=\"2\"/></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r></w:p>",
            &format!("{comment1}{reply1}"),
            reply_ext
        ),
        Err(ReviewError::CommentReferenceMisplaced(2))
    ));
    // Reply without parent -> UnknownCommentParent.
    assert!(matches!(
        parse_with_extended(
            &format!("<w:p>{markers}</w:p>"),
            &format!("{comment1}{reply1}"),
            "<w15:commentEx w15:paraId=\"22222222\" w15:paraIdParent=\"33333333\" w15:done=\"0\"/>"
        ),
        Err(ReviewError::DanglingCommentExParent {
            ref para_id,
            ref parent_para_id,
        }) if para_id == "22222222" && parent_para_id == "33333333"
    ));
    // Parent cycle.
    assert!(matches!(
        parse_with_extended(
            &format!("<w:p>{markers}</w:p>"),
            "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:p w14:paraId=\"11111111\"><w:r><w:t>one</w:t></w:r></w:p></w:comment><w:comment w:id=\"2\" w:author=\"B\" w:date=\"2024-06-15T09:01:00Z\"><w:p w14:paraId=\"22222222\"><w:r><w:t>two</w:t></w:r></w:p></w:comment>",
            "<w15:commentEx w15:paraId=\"11111111\" w15:paraIdParent=\"22222222\" w15:done=\"0\"/><w15:commentEx w15:paraId=\"22222222\" w15:paraIdParent=\"11111111\" w15:done=\"0\"/>"
        ),
        Err(ReviewError::CommentCycle(1))
    ));
    // Duplicate comment id.
    let plain_comment = "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:p><w:r><w:t>note</w:t></w:r></w:p></w:comment>";
    assert!(matches!(
        parse(
            &format!("<w:p>{markers}</w:p>"),
            &format!("{plain_comment}{plain_comment}")
        ),
        Err(ReviewError::DuplicateCommentId(1))
    ));
    // Non-standard w:resolved/w:parent and missing required attributes.
    assert!(matches!(
        parse(
            &format!("<w:p>{markers}</w:p>"),
            "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\" w:resolved=\"maybe\"><w:p><w:r><w:t>note</w:t></w:r></w:p></w:comment>"
        ),
        Err(ReviewError::NonStandardCommentAttribute(ref name)) if name == "w:resolved"
    ));
    assert!(matches!(
        parse(
            &format!("<w:p>{markers}</w:p>"),
            "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\" w:parent=\"2\"><w:p><w:r><w:t>note</w:t></w:r></w:p></w:comment>"
        ),
        Err(ReviewError::NonStandardCommentAttribute(ref name)) if name == "w:parent"
    ));
    assert!(matches!(
        parse(
            &format!("<w:p>{markers}</w:p>"),
            "<w:comment w:id=\"1\" w:author=\"A\"><w:p><w:r><w:t>note</w:t></w:r></w:p></w:comment>"
        ),
        Err(ReviewError::MalformedComments(_))
    ));
    assert!(matches!(
        parse(
            &format!("<w:p>{markers}</w:p>"),
            "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:p><w:r><w:t xml:space=\"collapse\">note</w:t></w:r></w:p></w:comment>"
        ),
        Err(ReviewError::MalformedComments(_))
    ));
}

#[test]
fn parser_rejects_empty_comment_body() {
    let comment = "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:p><w:r><w:t xml:space=\"preserve\"></w:t></w:r></w:p></w:comment>";
    let markers = "<w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r>";
    assert!(matches!(
        parse(&format!("<w:p>{markers}</w:p>"), comment),
        Err(ReviewError::EmptyCommentBody)
    ));
}

#[test]
fn canonical_roundtrip_pins_wrapper_order_and_attributes() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "XY", alice(1, "2024-06-15T09:00:00Z"))
        .expect("insert");
    document
        .track_deletion(0, 1, 2, alice(2, "2024-06-15T09:01:00Z"))
        .expect("delete");
    document
        .add_comment(alice(3, "2024-06-15T09:02:00Z"), "note", 0, 0, 1)
        .expect("comment");
    document
        .reply_to_comment(3, bob(4, "2024-06-15T09:03:00Z"), "reply")
        .expect("reply");
    document.resolve_comment(3).expect("resolve");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert_eq!(
        fragments.document_xml,
        format!(
            "<w:body xmlns:w=\"{WML_NS}\"><w:p><w:commentRangeStart w:id=\"3\"/><w:r><w:t xml:space=\"preserve\">a</w:t></w:r><w:commentRangeEnd w:id=\"3\"/><w:r><w:commentReference w:id=\"3\"/></w:r><w:r><w:commentReference w:id=\"4\"/></w:r><w:ins w:id=\"1\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:del w:id=\"2\" w:author=\"Alice\" w:date=\"2024-06-15T09:01:00Z\"><w:r><w:delText xml:space=\"preserve\">X</w:delText></w:r></w:del><w:r><w:t xml:space=\"preserve\">Y</w:t></w:r></w:ins><w:r><w:t xml:space=\"preserve\">b</w:t></w:r></w:p></w:body>"
        )
    );
    assert_eq!(
        fragments.comments_xml,
        format!(
            "<w:comments xmlns:w=\"{WML_NS}\" xmlns:w14=\"{W14}\"><w:comment w:id=\"3\" w:author=\"Alice\" w:date=\"2024-06-15T09:02:00Z\"><w:p w14:paraId=\"00000001\"><w:r><w:t xml:space=\"preserve\">note</w:t></w:r></w:p></w:comment><w:comment w:id=\"4\" w:author=\"Bob\" w:date=\"2024-06-15T09:03:00Z\"><w:p w14:paraId=\"00000002\"><w:r><w:t xml:space=\"preserve\">reply</w:t></w:r></w:p></w:comment></w:comments>"
        )
    );
    assert_eq!(
        fragments.comments_extended_xml,
        format!(
            "<w15:commentsEx xmlns:w15=\"{W15}\"><w15:commentEx w15:paraId=\"00000001\" w15:done=\"1\"/><w15:commentEx w15:paraId=\"00000002\" w15:paraIdParent=\"00000001\" w15:done=\"1\"/></w15:commentsEx>"
        )
    );
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);
}

fn nested_revision_xml(depth: usize, author: &str) -> String {
    let mut xml = String::from("<w:p>");
    for id in 1..=depth {
        xml.push_str(&format!(
            "<w:ins w:id=\"{id}\" w:author=\"{author}\" w:date=\"2024-06-15T09:00:00Z\">"
        ));
    }
    xml.push_str("<w:r><w:t>x</w:t></w:r>");
    for _ in 0..depth {
        xml.push_str("</w:ins>");
    }
    xml.push_str("</w:p>");
    xml
}

#[test]
fn parser_and_serializer_enforce_revision_nesting_depth_limit() {
    let limit = super::ooxml::MAX_REVIEW_NESTING_DEPTH;
    assert_eq!(limit, 64);

    let at_limit = parse(&nested_revision_xml(limit, "Alice"), "").expect("nesting at limit");
    assert_eq!(at_limit.revision_count(), limit);
    let fragments = at_limit.to_ooxml_fragments().expect("serialize at limit");
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse at limit"),
        at_limit
    );

    assert_eq!(
        parse(&nested_revision_xml(limit + 1, "Alice"), ""),
        Err(ReviewError::RevisionNestingTooDeep { limit })
    );

    let mut document = ReviewDocument::from_text("ab").expect("document");
    for index in 1..=limit {
        let id = u32::try_from(index).expect("revision id fits in u32");
        document
            .track_insertion(0, index, "XY", alice(id, "2024-06-15T09:00:00Z"))
            .expect("same-author nested insertion");
    }
    let before = document.clone();
    let id = u32::try_from(limit + 1).expect("revision id fits in u32");
    assert_eq!(
        document.track_insertion(0, limit + 1, "XY", alice(id, "2024-06-15T09:00:00Z")),
        Err(ReviewError::RevisionNestingTooDeep { limit })
    );
    assert_eq!(document, before);
}

#[test]
fn parser_rejects_deeply_nested_revision_membership_amplification() {
    const DEPTH: usize = 32;
    const CHARS: usize = 20_000;
    const WEIGHTED_PER_CHAR: usize = 1 + 2 * DEPTH + 1;
    const _: () = assert!(CHARS < super::ooxml::MAX_DOCUMENT_TOKENS);
    const _: () =
        assert!(CHARS * WEIGHTED_PER_CHAR > super::ooxml::MAX_REVISION_MEMBERSHIP_ENTRIES);

    let mut xml = String::from("<w:p>");
    for id in 1..=DEPTH {
        xml.push_str(&format!(
            "<w:ins w:id=\"{id}\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\">"
        ));
    }
    for id in (DEPTH + 1)..=(DEPTH * 2) {
        xml.push_str(&format!(
            "<w:del w:id=\"{id}\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\">"
        ));
    }
    let format_id = DEPTH * 2 + 1;
    xml.push_str(&format!(
        "<w:r><w:rPr><w:b/><w:rPrChange w:id=\"{format_id}\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr/></w:rPrChange></w:rPr><w:delText xml:space=\"preserve\">"
    ));
    xml.push_str(&"x".repeat(CHARS));
    xml.push_str("</w:delText></w:r>");
    for _ in 0..DEPTH {
        xml.push_str("</w:del>");
    }
    for _ in 0..DEPTH {
        xml.push_str("</w:ins>");
    }
    xml.push_str("</w:p>");

    let started = std::time::Instant::now();
    let error = parse(&xml, "").expect_err("deep nesting must be rejected");
    let elapsed = started.elapsed();
    assert!(
        matches!(
            &error,
            ReviewError::MalformedDocument(detail) if detail.contains("revision membership")
        ),
        "unexpected error: {error:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "weighted membership rejection took {elapsed:?}"
    );
}

#[test]
fn comments_extended_roundtrip_and_strict_validation() {
    let mut document = ReviewDocument::from_text("abcdef").expect("document");
    document
        .add_comment(
            alice(1, "2024-06-15T09:00:00Z"),
            "root\nsecond line",
            0,
            0,
            3,
        )
        .expect("root");
    document
        .reply_to_comment(1, bob(2, "2024-06-15T09:01:00Z"), "reply")
        .expect("reply");
    document.resolve_comment(1).expect("resolve");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert!(!fragments.comments_xml.contains("w:parent"));
    assert!(!fragments.comments_xml.contains("w:resolved"));
    assert_eq!(fragments.comments_xml.matches("w14:paraId=").count(), 2);
    assert!(fragments
        .comments_xml
        .contains("<w:p><w:r><w:t xml:space=\"preserve\">root</w:t>"));
    assert!(fragments.comments_xml.contains(
        "<w:p w14:paraId=\"00000001\"><w:r><w:t xml:space=\"preserve\">second line</w:t>"
    ));
    assert!(fragments
        .comments_extended_xml
        .starts_with(&format!("<w15:commentsEx xmlns:w15=\"{W15}\">")));
    assert_eq!(
        fragments
            .comments_extended_xml
            .matches("<w15:commentEx ")
            .count(),
        2
    );
    assert!(fragments.comments_extended_xml.contains(
        "<w15:commentEx w15:paraId=\"00000002\" w15:paraIdParent=\"00000001\" w15:done=\"1\"/>"
    ));
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert!(parsed.comment(1).expect("root").is_resolved());
    assert!(parsed.comment(2).expect("reply").is_resolved());
    assert_eq!(parsed.comment(2).expect("reply").parent_id(), Some(1));

    let markers = "<w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r>";
    let markers_with_reply = "<w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r><w:r><w:commentReference w:id=\"2\"/></w:r>";
    let root = "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:p w14:paraId=\"00000001\"><w:r><w:t>note</w:t></w:r></w:p></w:comment>";
    let reply = "<w:comment w:id=\"2\" w:author=\"B\" w:date=\"2024-06-15T09:01:00Z\"><w:p w14:paraId=\"00000002\"><w:r><w:t>reply</w:t></w:r></w:p></w:comment>";

    // resolved=0/1 parsed from w15:done without requiring thread consistency.
    let parsed = parse_with_extended(
        &format!("<w:p>{markers_with_reply}</w:p>"),
        &format!("{root}{reply}"),
        "<w15:commentEx w15:paraId=\"00000001\" w15:done=\"1\"/><w15:commentEx w15:paraId=\"00000002\" w15:paraIdParent=\"00000001\" w15:done=\"0\"/>",
    )
    .expect("valid commentsEx");
    assert!(parsed.comment(1).expect("root").is_resolved());
    assert!(!parsed.comment(2).expect("reply").is_resolved());
    assert_eq!(parsed.comment(2).expect("reply").parent_id(), Some(1));

    assert!(matches!(
        parse_with_extended(
            &format!("<w:p>{markers}</w:p>"),
            root,
            "<w15:commentEx w15:paraId=\"0000000D\" w15:done=\"0\"/>"
        ),
        Err(ReviewError::UnknownCommentParaId(ref value)) if value == "0000000D"
    ));
    assert!(matches!(
        parse_with_extended(
            &format!("<w:p>{markers_with_reply}</w:p>"),
            &format!("{root}{reply}"),
            "<w15:commentEx w15:paraId=\"00000002\" w15:paraIdParent=\"0000000C\" w15:done=\"0\"/>"
        ),
        Err(ReviewError::DanglingCommentExParent {
            ref para_id,
            ref parent_para_id,
        }) if para_id == "00000002" && parent_para_id == "0000000C"
    ));
    assert!(matches!(
        parse_with_extended(
            &format!("<w:p>{markers}</w:p>"),
            root,
            "<w15:commentEx w15:paraId=\"00000001\" w15:done=\"0\"/><w15:commentEx w15:paraId=\"00000001\" w15:done=\"1\"/>"
        ),
        Err(ReviewError::DuplicateCommentParaId(ref value)) if value == "00000001"
    ));
    assert!(matches!(
        parse_with_extended(
            &format!("<w:p>{markers}</w:p>"),
            "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:p w14:paraId=\"NOTHEX!!\"><w:r><w:t>note</w:t></w:r></w:p></w:comment>",
            ""
        ),
        Err(ReviewError::InvalidCommentParaId(ref value)) if value == "NOTHEX!!"
    ));
    assert!(matches!(
        parse_with_extended(
            &format!("<w:p>{markers}</w:p>"),
            "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:p w14:paraId=\"00000001\"><w:r><w:t>one</w:t></w:r></w:p></w:comment><w:comment w:id=\"2\" w:author=\"B\" w:date=\"2024-06-15T09:01:00Z\"><w:p w14:paraId=\"00000001\"><w:r><w:t>two</w:t></w:r></w:p></w:comment>",
            ""
        ),
        Err(ReviewError::DuplicateCommentParaId(ref value)) if value == "00000001"
    ));
    // Missing w15:done defaults to false per MS-DOCX.
    let parsed = parse_with_extended(
        &format!("<w:p>{markers}</w:p>"),
        root,
        "<w15:commentEx w15:paraId=\"00000001\"/>",
    )
    .expect("missing w15:done defaults to false");
    assert!(!parsed.comment(1).expect("root").is_resolved());
    assert!(matches!(
        parse_with_extended(
            &format!("<w:p>{markers}</w:p>"),
            root,
            "<w15:commentEx w15:paraId=\"00000001\" w15:done=\"2\"/>"
        ),
        Err(ReviewError::MalformedCommentsExtended(_))
    ));
    assert!(matches!(
        ReviewDocument::from_ooxml_with_extended(
            &format!("{DOC_OPEN}<w:p>{markers}</w:p></w:body>"),
            &format!("{COMMENTS_OPEN}{root}</w:comments>"),
            "<w15:commentsEx xmlns:w15=\"http://example.invalid/wordml\"/>"
        ),
        Err(ReviewError::MalformedCommentsExtended(_))
    ));
}

#[test]
fn format_changes_preserve_author_time_range_snapshot_and_accept_reject() {
    let mut document = ReviewDocument::from_paragraphs(["hello", "second"]).expect("document");
    document
        .track_run_format_change(
            0,
            1,
            4,
            "<w:b/><w:color w:val=\"FF0000\"/>",
            alice(1, "2024-06-15T09:00:00Z"),
        )
        .expect("run format change");
    document
        .track_paragraph_format_change(
            0,
            "<w:jc w:val=\"center\"/>",
            bob(2, "2024-06-15T09:01:00Z"),
        )
        .expect("paragraph format change");
    assert_eq!(
        document.revision(1).expect("rev1").kind(),
        RevisionKind::FormatChange
    );
    assert_eq!(
        document.revision(1).expect("rev1").format_change_scope(),
        Some(FormatChangeScope::Run)
    );
    assert_eq!(
        document.revision(1).expect("rev1").author().as_str(),
        "Alice"
    );
    assert_eq!(
        document.revision(1).expect("rev1").timestamp_utc().as_str(),
        "2024-06-15T09:00:00Z"
    );
    assert_eq!(
        document.revision(1).expect("rev1").previous_format_xml(),
        Some("")
    );
    assert_eq!(
        document.format_change_target(1).expect("target 1"),
        FormatChangeTarget::Run {
            paragraph: 0,
            start: 1,
            end: 4
        }
    );
    assert_eq!(
        document.format_change_target(2).expect("target 2"),
        FormatChangeTarget::Paragraph { paragraph: 0 }
    );
    assert_eq!(document.run_properties_at(0, 0).expect("prop 0"), "");
    assert_eq!(
        document.run_properties_at(0, 1).expect("prop 1"),
        "<w:b/><w:color w:val=\"FF0000\"/>"
    );
    assert_eq!(document.run_properties_at(0, 4).expect("prop 4"), "");
    assert_eq!(
        document.paragraph_properties(0).expect("ppr"),
        "<w:jc w:val=\"center\"/>"
    );
    assert_eq!(document.raw_text(), "hello\nsecond");
    assert_eq!(document.accepted_text(), "hello\nsecond");
    assert_eq!(document.rejected_text(), "hello\nsecond");

    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert!(fragments
        .document_xml
        .contains("<w:pPr><w:jc w:val=\"center\"/><w:pPrChange w:id=\"2\" w:author=\"Bob\" w:date=\"2024-06-15T09:01:00Z\"><w:pPr></w:pPr></w:pPrChange></w:pPr>"));
    assert!(fragments
        .document_xml
        .contains("<w:r><w:rPr><w:b/><w:color w:val=\"FF0000\"/><w:rPrChange w:id=\"1\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr></w:rPr></w:rPrChange></w:rPr><w:t xml:space=\"preserve\">ell</w:t></w:r>"));
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);

    let mut accepted_run = document.clone();
    accepted_run.accept_revision(1).expect("accept run format");
    assert_eq!(accepted_run.revision_count(), 1);
    assert_eq!(
        accepted_run.run_properties_at(0, 1).expect("kept format"),
        "<w:b/><w:color w:val=\"FF0000\"/>"
    );
    let accepted_run_fragments = accepted_run
        .to_ooxml_fragments()
        .expect("serialize accepted");
    assert!(!accepted_run_fragments.document_xml.contains("w:rPrChange"));
    assert!(accepted_run_fragments
        .document_xml
        .contains("<w:rPr><w:b/><w:color w:val=\"FF0000\"/></w:rPr>"));
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&accepted_run_fragments).expect("reparse"),
        accepted_run
    );

    let mut rejected_paragraph = document.clone();
    rejected_paragraph
        .reject_revision(2)
        .expect("reject paragraph format");
    assert_eq!(
        rejected_paragraph
            .paragraph_properties(0)
            .expect("restored ppr"),
        ""
    );
    assert!(!rejected_paragraph
        .to_ooxml_fragments()
        .expect("serialize rejected")
        .document_xml
        .contains("w:pPrChange"));
    assert_eq!(rejected_paragraph.revision_count(), 1);
    assert_eq!(
        rejected_paragraph
            .revision(1)
            .expect("run change remains")
            .kind(),
        RevisionKind::FormatChange
    );

    let mut accepted_paragraph = document.clone();
    accepted_paragraph
        .accept_revision(2)
        .expect("accept paragraph format");
    assert_eq!(
        accepted_paragraph
            .paragraph_properties(0)
            .expect("kept ppr"),
        "<w:jc w:val=\"center\"/>"
    );
    let mut rejected_run = document.clone();
    rejected_run.reject_revision(1).expect("reject run format");
    assert_eq!(rejected_run.run_properties_at(0, 1).expect("restored"), "");
    assert_eq!(rejected_run.run_properties_at(0, 0).expect("untouched"), "");

    let mut accepted_all = document.clone();
    accepted_all.accept_all();
    assert_eq!(accepted_all.revision_count(), 0);
    assert_eq!(
        accepted_all.run_properties_at(0, 1).expect("kept"),
        "<w:b/><w:color w:val=\"FF0000\"/>"
    );
    assert_eq!(
        accepted_all.paragraph_properties(0).expect("kept ppr"),
        "<w:jc w:val=\"center\"/>"
    );
    let mut rejected_all = document.clone();
    rejected_all.reject_all();
    assert_eq!(rejected_all.revision_count(), 0);
    assert_eq!(rejected_all.run_properties_at(0, 1).expect("restored"), "");
    assert_eq!(rejected_all.paragraph_properties(0).expect("restored"), "");

    // A follow-up change over accepted formatting records the previous snapshot
    // and restores it on reject.
    let mut sequential = document.clone();
    sequential.accept_revision(1).expect("accept first");
    sequential.accept_revision(2).expect("accept paragraph");
    sequential
        .track_run_format_change(0, 1, 4, "<w:i/>", bob(3, "2024-06-15T09:02:00Z"))
        .expect("second run format");
    assert_eq!(
        sequential.revision(3).expect("rev3").previous_format_xml(),
        Some("<w:b/><w:color w:val=\"FF0000\"/>")
    );
    let seq_fragments = sequential
        .to_ooxml_fragments()
        .expect("serialize sequential");
    assert!(seq_fragments.document_xml.contains(
        "<w:rPrChange w:id=\"3\" w:author=\"Bob\" w:date=\"2024-06-15T09:02:00Z\"><w:rPr><w:b/><w:color w:val=\"FF0000\"/></w:rPr></w:rPrChange>"
    ));
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&seq_fragments).expect("reparse sequential"),
        sequential
    );
    sequential.reject_revision(3).expect("reject second");
    assert_eq!(
        sequential
            .run_properties_at(0, 2)
            .expect("restored previous"),
        "<w:b/><w:color w:val=\"FF0000\"/>"
    );
}

#[test]
fn format_change_validation_and_malformed_snapshots_fail_closed() {
    let mut document = ReviewDocument::from_text("abc").expect("document");
    let before = document.clone();
    assert!(matches!(
        document.track_run_format_change(0, 0, 2, "<w:b>", alice(1, "2024-06-15T09:00:00Z")),
        Err(ReviewError::InvalidFormatting(_))
    ));
    assert_eq!(document, before);
    assert!(matches!(
        document.track_run_format_change(
            0,
            0,
            2,
            "<w:rPrChange w:id=\"9\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr/></w:rPrChange>",
            alice(1, "2024-06-15T09:00:00Z")
        ),
        Err(ReviewError::InvalidFormatting(_))
    ));
    assert_eq!(document, before);
    assert!(matches!(
        document.track_paragraph_format_change(
            0,
            "<w:pPrChange w:id=\"9\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:pPr/></w:pPrChange>",
            alice(1, "2024-06-15T09:00:00Z")
        ),
        Err(ReviewError::InvalidFormatting(_))
    ));
    assert_eq!(document, before);
    assert!(matches!(
        document.track_run_format_change(0, 0, 2, "<w:b/>", alice(1, "2024-06-15T09:00:00Z")),
        Ok(())
    ));
    assert!(matches!(
        document.track_run_format_change(0, 0, 2, "<w:i/>", bob(2, "2024-06-15T09:01:00Z")),
        Err(ReviewError::OverlappingRevisions {
            first: 1,
            second: 2
        })
    ));
    assert!(matches!(
        document.track_paragraph_format_change(
            0,
            "<w:jc w:val=\"center\"/>",
            bob(3, "2024-06-15T09:02:00Z")
        ),
        Ok(())
    ));
    assert!(matches!(
        document.track_paragraph_format_change(
            0,
            "<w:jc w:val=\"left\"/>",
            alice(4, "2024-06-15T09:03:00Z")
        ),
        Err(ReviewError::OverlappingRevisions {
            first: 3,
            second: 4
        })
    ));

    // Mixed run properties cannot be targeted by one formatting change.
    let mixed = parse(
        "<w:p><w:r><w:rPr><w:b/></w:rPr><w:t>a</w:t></w:r><w:r><w:t>b</w:t></w:r></w:p>",
        "",
    )
    .expect("mixed props document");
    let mut mixed = mixed;
    assert!(matches!(
        mixed.track_run_format_change(0, 0, 2, "<w:i/>", alice(1, "2024-06-15T09:00:00Z")),
        Err(ReviewError::InvalidFormatting(_))
    ));

    // Malformed rPrChange/pPrChange snapshots fail closed on parse.
    let valid_run = "<w:p><w:r><w:rPr><w:b/><w:rPrChange w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr><w:i/></w:rPr></w:rPrChange></w:rPr><w:t>a</w:t></w:r></w:p>";
    let parsed = parse(valid_run, "").expect("valid rPrChange");
    assert_eq!(
        parsed.revision(1).expect("format revision").kind(),
        RevisionKind::FormatChange
    );
    assert_eq!(parsed.run_properties_at(0, 0).expect("props"), "<w:b/>");
    let fragments = parsed.to_ooxml_fragments().expect("serialize valid");
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse"),
        parsed
    );
    let malformed_cases = [
        // Missing attributes.
        "<w:p><w:r><w:rPr><w:rPrChange w:id=\"1\" w:author=\"A\"><w:rPr/></w:rPrChange></w:rPr><w:t>a</w:t></w:r></w:p>",
        "<w:p><w:r><w:rPr><w:rPrChange w:id=\"1\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr/></w:rPrChange></w:rPr><w:t>a</w:t></w:r></w:p>",
        "<w:p><w:r><w:rPr><w:rPrChange w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr/></w:rPrChange></w:rPr><w:t>a</w:t></w:r></w:p>",
        // Missing or wrong previous snapshot wrapper.
        "<w:p><w:r><w:rPr><w:rPrChange w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/></w:rPr><w:t>a</w:t></w:r></w:p>",
        "<w:p><w:r><w:rPr><w:rPrChange w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:b/></w:rPrChange></w:rPr><w:t>a</w:t></w:r></w:p>",
        // Nested change inside the previous snapshot.
        "<w:p><w:r><w:rPr><w:rPrChange w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr><w:rPrChange w:id=\"2\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr/></w:rPrChange><w:b/></w:rPr></w:rPrChange></w:rPr><w:t>a</w:t></w:r></w:p>",
        // Change not last child.
        "<w:p><w:r><w:rPr><w:rPrChange w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr/></w:rPrChange><w:b/></w:rPr><w:t>a</w:t></w:r></w:p>",
        // Malformed pPrChange.
        "<w:p><w:pPr><w:jc w:val=\"center\"/><w:pPrChange w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:pPr><w:jc w:val=\"left\"/></w:pPr><w:pPr/></w:pPrChange></w:pPr><w:r><w:t>a</w:t></w:r></w:p>",
        // Duplicate revision id between w:ins and w:rPrChange.
        "<w:p><w:r><w:rPr><w:rPrChange w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr/></w:rPrChange></w:rPr><w:t>a</w:t></w:r><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>b</w:t></w:r></w:ins></w:p>",
    ];
    for body in malformed_cases {
        assert!(
            parse(body, "").is_err(),
            "malformed format change must fail closed: {body}"
        );
    }
}

#[test]
fn move_revision_roundtrip_accept_reject_and_validation() {
    let mut document =
        ReviewDocument::from_paragraphs(["hello world", "second"]).expect("document");
    document
        .track_move(0, 6, 11, 1, 6, alice(1, "2024-06-15T09:00:00Z"))
        .expect("track move");
    let revision = document.revision(1).expect("move revision");
    assert_eq!(revision.kind(), RevisionKind::Move);
    assert_eq!(revision.author().as_str(), "Alice");
    assert_eq!(revision.timestamp_utc().as_str(), "2024-06-15T09:00:00Z");
    assert_eq!(revision.move_name(), Some("move1"));
    let range = document.move_range(1).expect("move range");
    assert_eq!(range.name, "move1");
    assert_eq!(
        range.source,
        crate::review::RevisionSpan {
            paragraph: 0,
            start: 6,
            end: 11
        }
    );
    assert_eq!(
        range.destination,
        crate::review::RevisionSpan {
            paragraph: 1,
            start: 6,
            end: 11
        }
    );
    assert_eq!(range.text, "world");
    assert_eq!(document.raw_text(), "hello world\nsecondworld");
    assert_eq!(document.accepted_text(), "hello \nsecondworld");
    assert_eq!(document.rejected_text(), "hello world\nsecond");

    let fragments = document.to_ooxml_fragments().expect("serialize move");
    assert!(fragments
        .document_xml
        .contains("<w:moveFromRangeStart w:id=\"3\" w:name=\"move1\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"1\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t xml:space=\"preserve\">world</w:t></w:r></w:moveFrom><w:moveFromRangeEnd w:id=\"3\"/>"));
    assert!(fragments
        .document_xml
        .contains("<w:moveToRangeStart w:id=\"4\" w:name=\"move1\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveTo w:id=\"2\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t xml:space=\"preserve\">world</w:t></w:r></w:moveTo><w:moveToRangeEnd w:id=\"4\"/>"));
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse move");
    assert_eq!(parsed, document);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);

    let mut accepted = document.clone();
    let outcome = accepted.accept_revision(1).expect("accept move");
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(accepted.revision_count(), 0);
    assert_eq!(accepted.raw_text(), "hello \nsecondworld");
    let accepted_fragments = accepted.to_ooxml_fragments().expect("serialize accepted");
    assert!(!accepted_fragments.document_xml.contains("w:moveFrom"));
    assert!(!accepted_fragments.document_xml.contains("w:moveTo"));
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&accepted_fragments).expect("reparse accepted"),
        accepted
    );

    let mut rejected = document.clone();
    let outcome = rejected.reject_revision(1).expect("reject move");
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(rejected.revision_count(), 0);
    assert_eq!(rejected.raw_text(), "hello world\nsecond");
    let rejected_fragments = rejected.to_ooxml_fragments().expect("serialize rejected");
    assert!(!rejected_fragments.document_xml.contains("w:moveFrom"));
    assert!(!rejected_fragments.document_xml.contains("w:moveTo"));
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&rejected_fragments).expect("reparse rejected"),
        rejected
    );

    let mut accepted_all = document.clone();
    accepted_all.accept_all();
    assert_eq!(accepted_all.raw_text(), "hello \nsecondworld");
    let mut rejected_all = document.clone();
    rejected_all.reject_all();
    assert_eq!(rejected_all.raw_text(), "hello world\nsecond");

    // Parsing crafted move markup pairs moveFrom/moveTo by w:name and
    // preserves the moveFrom revision id, attribution, ranges and text.
    let crafted = "<w:p><w:moveFromRangeStart w:id=\"10\" w:name=\"moveA\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"11\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>alpha</w:t></w:r></w:moveFrom><w:moveFromRangeEnd w:id=\"10\"/><w:r><w:t xml:space=\"preserve\"> beta </w:t></w:r><w:moveToRangeStart w:id=\"12\" w:name=\"moveA\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveTo w:id=\"13\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>alpha</w:t></w:r></w:moveTo><w:moveToRangeEnd w:id=\"12\"/></w:p>";
    let parsed = parse(crafted, "").expect("parse crafted move");
    assert_eq!(parsed.revision_count(), 1);
    let revision = parsed.revision(11).expect("move revision id 11");
    assert_eq!(revision.kind(), RevisionKind::Move);
    assert_eq!(revision.move_name(), Some("moveA"));
    assert_eq!(revision.author().as_str(), "Alice");
    assert_eq!(revision.timestamp_utc().as_str(), "2024-06-15T09:00:00Z");
    let range = parsed.move_range(11).expect("range");
    assert_eq!(range.name, "moveA");
    assert_eq!(
        range.source,
        crate::review::RevisionSpan {
            paragraph: 0,
            start: 0,
            end: 5
        }
    );
    assert_eq!(
        range.destination,
        crate::review::RevisionSpan {
            paragraph: 0,
            start: 11,
            end: 16
        }
    );
    assert_eq!(range.text, "alpha");
    assert_eq!(parsed.raw_text(), "alpha beta alpha");
    assert_eq!(parsed.accepted_text(), " beta alpha");
    assert_eq!(parsed.rejected_text(), "alpha beta ");
    let reserialized = parsed.to_ooxml_fragments().expect("reserialize crafted");
    let reparsed = ReviewDocument::from_ooxml_fragments(&reserialized).expect("reparse crafted");
    assert_eq!(reparsed, parsed);

    // API validation is atomic for invalid moves.
    let mut invalid = ReviewDocument::from_paragraphs(["hello world", "second"]).expect("doc");
    let snapshot = invalid.clone();
    assert_eq!(
        invalid.track_move(0, 6, 11, 0, 8, alice(1, "2024-06-15T09:00:00Z")),
        Err(ReviewError::MoveDestinationInsideSource)
    );
    assert_eq!(invalid, snapshot);
    assert!(matches!(
        invalid.track_move(0, 6, 11, 9, 0, alice(1, "2024-06-15T09:00:00Z")),
        Err(ReviewError::ParagraphOutOfRange { index: 9, count: 2 })
    ));
    assert_eq!(invalid, snapshot);
    invalid
        .track_insertion(0, 0, "X", bob(2, "2024-06-15T09:01:00Z"))
        .expect("insert");
    let with_insert = invalid.clone();
    assert!(matches!(
        invalid.track_move(0, 0, 6, 1, 0, alice(1, "2024-06-15T09:00:00Z")),
        Err(ReviewError::OverlappingRevisions { .. })
    ));
    assert_eq!(invalid, with_insert);

    // Unpaired move ranges and malformed move markup fail closed.
    let bad_move_cases = [
        (
            "<w:p><w:moveFromRangeStart w:id=\"10\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"11\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:moveFrom></w:p>",
            "unclosed range",
        ),
        (
            "<w:p><w:moveFrom w:id=\"11\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:moveFrom></w:p>",
            "moveFrom outside range",
        ),
        (
            "<w:p><w:moveFromRangeEnd w:id=\"10\"/></w:p>",
            "end without start",
        ),
        (
            "<w:p><w:moveFromRangeStart w:id=\"10\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFromRangeEnd w:id=\"10\"/></w:p>",
            "range without content",
        ),
        (
            "<w:p><w:moveFromRangeStart w:id=\"10\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"11\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:moveFrom><w:moveFromRangeEnd w:id=\"99\"/></w:p>",
            "end id mismatch",
        ),
        (
            "<w:p><w:moveFromRangeStart w:id=\"10\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"11\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:moveFrom><w:moveFromRangeEnd w:id=\"10\"/><w:moveFromRangeStart w:id=\"10\" w:name=\"m2\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"12\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>y</w:t></w:r></w:moveFrom><w:moveFromRangeEnd w:id=\"10\"/></w:p>",
            "duplicate range start id",
        ),
        (
            "<w:p><w:moveFromRangeStart w:id=\"10\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"11\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:moveFrom><w:moveFromRangeEnd w:id=\"10\"/><w:moveToRangeStart w:id=\"12\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveTo w:id=\"11\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:moveTo><w:moveToRangeEnd w:id=\"12\"/></w:p>",
            "duplicate annotation id",
        ),
        (
            "<w:p><w:moveFromRangeStart w:id=\"10\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"11\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:moveFrom><w:moveFromRangeEnd w:id=\"10\"/><w:moveToRangeStart w:id=\"12\" w:name=\"m\" w:author=\"B\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveTo w:id=\"13\" w:author=\"B\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:moveTo><w:moveToRangeEnd w:id=\"12\"/></w:p>",
            "attribution mismatch",
        ),
        (
            "<w:p><w:moveFromRangeStart w:id=\"10\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"11\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:moveFrom><w:moveFromRangeEnd w:id=\"10\"/><w:moveToRangeStart w:id=\"12\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveTo w:id=\"13\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>y</w:t></w:r></w:moveTo><w:moveToRangeEnd w:id=\"12\"/></w:p>",
            "text mismatch",
        ),
        (
            "<w:p><w:moveFromRangeStart w:id=\"10\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"11\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:moveFrom><w:moveFromRangeEnd w:id=\"10\"/><w:moveToRangeStart w:id=\"12\" w:name=\"other\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveTo w:id=\"13\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:moveTo><w:moveToRangeEnd w:id=\"12\"/></w:p>",
            "mismatched move names",
        ),
        (
            "<w:p><w:moveFromRangeStart w:id=\"10\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"11\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:delText>x</w:delText></w:r></w:moveFrom><w:moveFromRangeEnd w:id=\"10\"/></w:p>",
            "w:delText inside moveFrom",
        ),
        (
            "<w:p><w:moveToRangeStart w:id=\"10\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveTo w:id=\"11\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:delText>x</w:delText></w:r></w:moveTo><w:moveToRangeEnd w:id=\"10\"/></w:p>",
            "w:delText inside moveTo",
        ),
    ];
    for (body, label) in bad_move_cases {
        let result = parse(body, "");
        assert!(result.is_err(), "case {label} must be rejected");
    }
    assert!(matches!(
        parse(
            "<w:p><w:moveFromRangeStart w:id=\"10\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"11\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:moveFrom><w:moveFromRangeEnd w:id=\"10\"/></w:p>",
            ""
        ),
        Err(ReviewError::UnpairedMoveRange(_))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:moveFromRangeStart w:id=\"10\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"11\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:moveFrom><w:moveFromRangeEnd w:id=\"10\"/><w:moveToRangeStart w:id=\"12\" w:name=\"m\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveTo w:id=\"13\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>y</w:t></w:r></w:moveTo><w:moveToRangeEnd w:id=\"12\"/></w:p>",
            ""
        ),
        Err(ReviewError::MoveTextMismatch { id: 11 })
    ));
}

fn rpr_change_ids(document_xml: &str) -> Vec<&str> {
    const MARKER: &str = "w:rPrChange w:id=\"";
    let mut ids = Vec::new();
    let mut rest = document_xml;
    while let Some(position) = rest.find(MARKER) {
        let after_marker = &rest[position + MARKER.len()..];
        let Some(end) = after_marker.find('"') else {
            break;
        };
        ids.push(&after_marker[..end]);
        rest = &after_marker[end + 1..];
    }
    ids
}

#[test]
fn format_run_spanning_comment_marker_fails_closed_and_per_segment_roundtrips() {
    let mut document = ReviewDocument::from_text("abcdef").expect("document");
    document
        .track_run_format_change(0, 0, 6, "<w:b/>", alice(1, "2024-06-15T09:00:00Z"))
        .expect("format run");
    let before = document.clone();
    assert!(matches!(
        document.add_comment(bob(2, "2024-06-15T09:01:00Z"), "inside", 0, 2, 4),
        Err(ReviewError::InvalidFormatting(ref msg))
            if msg.contains("cannot span revision or comment anchor boundaries")
    ));
    assert_eq!(document, before, "failed comment must leave doc unchanged");

    // Reverse order: comment first, format spanning comment boundaries fails closed.
    let mut comment_first = ReviewDocument::from_text("abcdef").expect("document");
    comment_first
        .add_comment(bob(4, "2024-06-15T09:01:00Z"), "inside", 0, 2, 4)
        .expect("comment");
    let before = comment_first.clone();
    assert!(matches!(
        comment_first.track_run_format_change(0, 0, 6, "<w:b/>", alice(1, "2024-06-15T09:00:00Z")),
        Err(ReviewError::InvalidFormatting(ref msg))
            if msg.contains("cannot span revision or comment anchor boundaries")
    ));
    assert_eq!(
        comment_first, before,
        "failed format must leave doc unchanged"
    );

    // Explicit per-segment FormatRuns across comment boundaries round-trip 1-to-1.
    comment_first
        .track_run_format_change(0, 0, 2, "<w:b/>", alice(1, "2024-06-15T09:00:00Z"))
        .expect("segment 1");
    comment_first
        .track_run_format_change(0, 2, 4, "<w:b/>", alice(2, "2024-06-15T09:00:00Z"))
        .expect("segment 2");
    comment_first
        .track_run_format_change(0, 4, 6, "<w:b/>", alice(3, "2024-06-15T09:00:00Z"))
        .expect("segment 3");
    let fragments = comment_first.to_ooxml_fragments().expect("serialize");
    let ids = rpr_change_ids(&fragments.document_xml);
    assert_eq!(ids, vec!["1", "2", "3"], "exact 1-to-1 rPrChange ids");
    assert!(fragments.document_xml.contains(
        "<w:r><w:rPr><w:b/><w:rPrChange w:id=\"1\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr></w:rPr></w:rPrChange></w:rPr><w:t xml:space=\"preserve\">ab</w:t></w:r>"
    ));
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse per-segment");
    assert_eq!(parsed, comment_first);
    assert_eq!(parsed.revision_count(), 3);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);

    let mut rejected = parsed.clone();
    rejected.reject_revision(1).expect("reject first segment");
    for index in 0..2 {
        assert_eq!(rejected.run_properties_at(0, index).expect("props"), "");
    }
    for index in 2..6 {
        assert_eq!(
            rejected.run_properties_at(0, index).expect("props"),
            "<w:b/>"
        );
    }
    assert_eq!(rejected.revision_count(), 2);
    let mut accepted = parsed;
    accepted.accept_revision(1).expect("accept first segment");
    assert_eq!(accepted.revision_count(), 2);
    assert!(accepted.revision(2).is_some());
    assert!(accepted.revision(3).is_some());
}

#[test]
fn format_revisions_separated_by_comment_marker_stay_independent() {
    let comments = "<w:comment w:id=\"3\" w:author=\"Bob\" w:date=\"2024-06-15T08:59:00Z\"><w:p w14:paraId=\"00000001\"><w:r><w:t>note</w:t></w:r></w:p></w:comment>";
    let body = "<w:p>\
<w:r><w:rPr><w:b/><w:rPrChange w:id=\"1\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr/></w:rPrChange></w:rPr><w:t>ab</w:t></w:r>\
<w:commentRangeStart w:id=\"3\"/><w:commentRangeEnd w:id=\"3\"/>\
<w:r><w:commentReference w:id=\"3\"/></w:r>\
<w:r><w:rPr><w:b/><w:rPrChange w:id=\"2\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr/></w:rPrChange></w:rPr><w:t>cd</w:t></w:r>\
</w:p>";
    let parsed = parse(body, comments).expect("parse separated format revisions");
    assert_eq!(parsed.revision_count(), 2);
    assert_eq!(parsed.run_properties_at(0, 2).expect("props"), "<w:b/>");
    let mut rejected = parsed.clone();
    rejected
        .reject_revision(1)
        .expect("reject first format revision");
    assert_eq!(rejected.run_properties_at(0, 0).expect("props"), "");
    assert_eq!(rejected.run_properties_at(0, 1).expect("props"), "");
    assert_eq!(rejected.run_properties_at(0, 2).expect("props"), "<w:b/>");
    assert_eq!(rejected.run_properties_at(0, 3).expect("props"), "<w:b/>");
    assert!(rejected.revision(2).is_some());
    rejected
        .reject_revision(2)
        .expect("reject second format revision");
    assert_eq!(rejected.revision_count(), 0);
    for index in 0..4 {
        assert_eq!(rejected.run_properties_at(0, index).expect("props"), "");
    }
}

#[test]
fn format_run_spanning_insert_or_delete_fails_closed_and_per_segment_roundtrips() {
    let mut document = ReviewDocument::from_text("abcdef").expect("document");
    document
        .track_insertion(0, 2, "XY", bob(1, "2024-06-15T09:00:00Z"))
        .expect("insertion");
    document
        .track_deletion(0, 0, 1, bob(2, "2024-06-15T09:01:00Z"))
        .expect("deletion");
    let before = document.clone();
    assert!(matches!(
        document.track_run_format_change(0, 0, 8, "<w:i/>", bob(3, "2024-06-15T09:02:00Z")),
        Err(ReviewError::InvalidFormatting(ref msg))
            if msg.contains("cannot span revision or comment anchor boundaries")
    ));
    assert_eq!(document, before, "failed format must leave doc unchanged");

    // Per-segment FormatRuns wholly inside/outside w:ins and w:del round-trip 1-to-1.
    document
        .track_run_format_change(0, 0, 1, "<w:i/>", bob(3, "2024-06-15T09:02:00Z"))
        .expect("format inside deletion");
    document
        .track_run_format_change(0, 1, 2, "<w:i/>", bob(4, "2024-06-15T09:02:00Z"))
        .expect("format plain gap");
    document
        .track_run_format_change(0, 2, 4, "<w:i/>", bob(5, "2024-06-15T09:02:00Z"))
        .expect("format inside insertion");
    document
        .track_run_format_change(0, 4, 8, "<w:i/>", bob(6, "2024-06-15T09:02:00Z"))
        .expect("format trailing plain");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    let ids = rpr_change_ids(&fragments.document_xml);
    assert_eq!(ids, vec!["3", "4", "5", "6"], "exact 1-to-1 rPrChange ids");
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse per-segment");
    assert_eq!(parsed, document);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);
    assert_eq!(
        parsed.format_change_target(5).expect("ins segment target"),
        FormatChangeTarget::Run {
            paragraph: 0,
            start: 2,
            end: 4
        }
    );

    let mut rejected = parsed.clone();
    rejected.reject_revision(5).expect("reject ins segment");
    assert_eq!(rejected.run_properties_at(0, 0).expect("props"), "<w:i/>");
    assert_eq!(rejected.run_properties_at(0, 2).expect("props"), "");
    assert_eq!(rejected.run_properties_at(0, 3).expect("props"), "");
    assert_eq!(rejected.run_properties_at(0, 4).expect("props"), "<w:i/>");
    let mut accepted = parsed;
    accepted.accept_revision(5).expect("accept ins segment");
    assert_eq!(accepted.run_properties_at(0, 2).expect("props"), "<w:i/>");
    assert_eq!(accepted.revision_count(), 5);

    // Same-author insertion strictly inside an existing format revision also
    // fails closed rather than splitting a single FormatRun.
    let mut format_first = ReviewDocument::from_text("abcdef").expect("document");
    format_first
        .track_run_format_change(0, 1, 5, "<w:b/>", alice(1, "2024-06-15T09:00:00Z"))
        .expect("format first");
    let before = format_first.clone();
    assert!(matches!(
        format_first.track_insertion(0, 3, "Z", alice(2, "2024-06-15T09:01:00Z")),
        Err(ReviewError::InvalidFormatting(ref msg))
            if msg.contains("cannot span revision or comment anchor boundaries")
    ));
    assert_eq!(
        format_first, before,
        "failed insertion must leave doc unchanged"
    );
}

#[test]
fn adjacent_format_revisions_across_ins_and_del_stay_independent() {
    let ins_body = "<w:p>\
<w:r><w:rPr><w:b/><w:rPrChange w:id=\"1\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr/></w:rPrChange></w:rPr><w:t>ab</w:t></w:r>\
<w:ins w:id=\"3\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\">\
<w:r><w:rPr><w:b/><w:rPrChange w:id=\"2\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr/></w:rPrChange></w:rPr><w:t>cd</w:t></w:r>\
</w:ins>\
</w:p>";
    let parsed = parse(ins_body, "").expect("parse adjacent format across ins");
    assert_eq!(parsed.revision_count(), 3);
    assert!(parsed.revision(1).is_some());
    assert!(parsed.revision(2).is_some());
    assert!(parsed.revision(3).is_some());
    let fragments = parsed.to_ooxml_fragments().expect("serialize");
    assert_eq!(rpr_change_ids(&fragments.document_xml), vec!["1", "2"]);
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse"),
        parsed
    );
    let mut rejected = parsed.clone();
    rejected.reject_revision(1).expect("reject rev 1");
    assert_eq!(rejected.run_properties_at(0, 0).expect("props"), "");
    assert_eq!(rejected.run_properties_at(0, 1).expect("props"), "");
    assert_eq!(rejected.run_properties_at(0, 2).expect("props"), "<w:b/>");
    assert_eq!(rejected.run_properties_at(0, 3).expect("props"), "<w:b/>");
    assert!(rejected.revision(2).is_some());
    let mut accepted = parsed;
    accepted.accept_revision(2).expect("accept rev 2");
    assert!(accepted.revision(1).is_some());
    assert!(accepted.revision(2).is_none());

    let del_body = "<w:p>\
<w:r><w:rPr><w:b/><w:rPrChange w:id=\"1\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr/></w:rPrChange></w:rPr><w:t>ab</w:t></w:r>\
<w:del w:id=\"3\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\">\
<w:r><w:rPr><w:b/><w:rPrChange w:id=\"2\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:rPr/></w:rPrChange></w:rPr><w:delText>cd</w:delText></w:r>\
</w:del>\
</w:p>";
    let parsed_del = parse(del_body, "").expect("parse adjacent format across del");
    assert_eq!(parsed_del.revision_count(), 3);
    assert_eq!(
        rpr_change_ids(&parsed_del.to_ooxml_fragments().expect("ser").document_xml),
        vec!["1", "2"]
    );
    let mut rejected_del = parsed_del;
    rejected_del.reject_revision(2).expect("reject rev 2");
    assert_eq!(
        rejected_del.run_properties_at(0, 0).expect("props"),
        "<w:b/>"
    );
    assert_eq!(rejected_del.run_properties_at(0, 2).expect("props"), "");
    assert!(rejected_del.revision(1).is_some());
}

#[test]
fn format_wholly_inside_ins_and_matching_comment_anchor_roundtrip() {
    let mut document = ReviewDocument::from_text("hello world").expect("document");
    document
        .track_insertion(0, 6, "new ", alice(1, "2024-06-15T09:00:00Z"))
        .expect("insertion");
    document
        .track_run_format_change(0, 6, 10, "<w:b/>", alice(2, "2024-06-15T09:01:00Z"))
        .expect("format wholly inside insertion");
    document
        .add_comment(bob(3, "2024-06-15T09:02:00Z"), "world note", 0, 10, 15)
        .expect("comment");
    document
        .track_run_format_change(0, 10, 15, "<w:i/>", alice(4, "2024-06-15T09:03:00Z"))
        .expect("format matching comment anchor");

    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert_eq!(rpr_change_ids(&fragments.document_xml), vec!["2", "4"]);
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);
}

#[test]
fn comment_para_ids_are_nonzero_31_bit_and_parser_rejects_invalid_values() {
    for id in [0u32, 1, 42, 0x7FFF_FFFF, u32::MAX] {
        let mut document = ReviewDocument::from_text("a").expect("document");
        document
            .add_comment(alice(id, "2024-06-15T09:00:00Z"), "note", 0, 0, 1)
            .expect("comment");
        let fragments = document.to_ooxml_fragments().expect("serialize");
        assert!(fragments.comments_xml.contains("w14:paraId=\"00000001\""));
        assert!(fragments
            .comments_extended_xml
            .contains("w15:paraId=\"00000001\""));
        assert_eq!(
            ReviewDocument::from_ooxml_fragments(&fragments).expect("parse"),
            document
        );
        assert_eq!(
            document.to_ooxml_fragments().expect("reserialize"),
            fragments
        );
    }

    // Sequential paraIds follow sorted comment ids and decouple from raw ids.
    let mut document = ReviewDocument::from_text("abcdef").expect("document");
    document
        .add_comment(alice(0, "2024-06-15T09:00:00Z"), "root", 0, 0, 3)
        .expect("root");
    document
        .reply_to_comment(0, bob(u32::MAX, "2024-06-15T09:01:00Z"), "reply")
        .expect("reply");
    document
        .add_comment(alice(7, "2024-06-15T09:02:00Z"), "other", 0, 4, 6)
        .expect("other");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert!(fragments.comments_xml.contains("<w:comment w:id=\"0\""));
    assert!(fragments
        .comments_xml
        .contains("<w:comment w:id=\"4294967295\""));
    for expected in ["00000001", "00000002", "00000003"] {
        assert!(
            fragments
                .comments_xml
                .contains(&format!("w14:paraId=\"{expected}\"")),
            "missing paraId {expected}"
        );
        assert!(
            fragments
                .comments_extended_xml
                .contains(&format!("w15:paraId=\"{expected}\"")),
            "missing commentsEx paraId {expected}"
        );
    }
    assert!(fragments
        .comments_extended_xml
        .contains("w15:paraIdParent=\"00000001\""));
    for value in fragments.comments_xml.split("w14:paraId=\"").skip(1) {
        let hex = value.split('"').next().expect("paraId value");
        let numeric = u32::from_str_radix(hex, 16).expect("hex");
        assert!((1..=0x7FFF_FFFF).contains(&numeric));
    }
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&fragments).expect("parse edge ids"),
        document
    );

    let markers = "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r></w:p>";
    for bad in ["00000000", "80000000", "C07A00A4", "FFFFFFFF"] {
        let comments = format!(
            "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:p w14:paraId=\"{bad}\"><w:r><w:t>note</w:t></w:r></w:p></w:comment>"
        );
        assert!(
            matches!(
                parse(markers, &comments),
                Err(ReviewError::InvalidCommentParaId(ref value)) if value == bad
            ),
            "paraId {bad} must be rejected"
        );
    }
}

#[test]
fn canonical_property_elements_enforce_depth_and_size_limits() {
    let limit = super::ooxml::MAX_PROPERTY_NESTING_DEPTH;
    assert_eq!(limit, 32);
    fn nested_property_xml(levels: usize) -> String {
        let mut xml = String::new();
        for _ in 0..levels.saturating_sub(1) {
            xml.push_str("<w:x>");
        }
        xml.push_str("<w:x/>");
        for _ in 0..levels.saturating_sub(1) {
            xml.push_str("</w:x>");
        }
        xml
    }
    let at_limit = format!(
        "<w:p><w:r><w:rPr>{}</w:rPr><w:t>a</w:t></w:r></w:p>",
        nested_property_xml(limit)
    );
    assert!(parse(&at_limit, "").is_ok(), "depth at limit is accepted");
    let too_deep = format!(
        "<w:p><w:r><w:rPr>{}</w:rPr><w:t>a</w:t></w:r></w:p>",
        nested_property_xml(limit + 1)
    );
    assert!(matches!(
        parse(&too_deep, ""),
        Err(ReviewError::MalformedDocument(_))
    ));
    let too_deep_ppr = format!(
        "<w:p><w:pPr>{}</w:pPr><w:r><w:t>a</w:t></w:r></w:p>",
        nested_property_xml(limit + 1)
    );
    assert!(matches!(
        parse(&too_deep_ppr, ""),
        Err(ReviewError::MalformedDocument(_))
    ));
    let too_deep_change = format!(
        "<w:p><w:pPr><w:pPrChange w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:pPr>{}</w:pPr></w:pPrChange></w:pPr><w:r><w:t>a</w:t></w:r></w:p>",
        nested_property_xml(limit + 1)
    );
    assert!(matches!(
        parse(&too_deep_change, ""),
        Err(ReviewError::MalformedDocument(_))
    ));
    let mut document = ReviewDocument::from_text("a").expect("document");
    assert!(matches!(
        document.track_run_format_change(
            0,
            0,
            1,
            &nested_property_xml(limit + 1),
            alice(1, "2024-06-15T09:00:00Z")
        ),
        Err(ReviewError::InvalidFormatting(_))
    ));

    let huge_value = "A".repeat(super::ooxml::MAX_PROPERTY_XML_BYTES);
    let huge =
        format!("<w:p><w:r><w:rPr><w:x w:val=\"{huge_value}\"/></w:rPr><w:t>a</w:t></w:r></w:p>");
    assert!(matches!(
        parse(&huge, ""),
        Err(ReviewError::MalformedDocument(_))
    ));
    assert!(matches!(
        document.track_run_format_change(
            0,
            0,
            1,
            &format!("<w:x w:val=\"{huge_value}\"/>"),
            alice(1, "2024-06-15T09:00:00Z")
        ),
        Err(ReviewError::InvalidFormatting(_))
    ));
}

#[test]
fn moving_content_before_comment_anchor_keeps_comment_anchored_to_target() {
    let mut document = ReviewDocument::from_text("abc").expect("document");
    document
        .add_comment(bob(2, "2024-06-15T09:00:00Z"), "anchored to b", 0, 1, 2)
        .expect("comment on b");
    document
        .track_move(0, 2, 3, 0, 1, alice(1, "2024-06-15T09:01:00Z"))
        .expect("move c before b");
    let mut accepted = document.clone();
    accepted.accept_revision(1).expect("accept move");
    assert_eq!(accepted.raw_text(), "acb");
    assert_eq!(accepted.comment_anchor_text(2).expect("anchor"), "b");
    assert_eq!(
        accepted.comment_anchor(2).expect("anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 2,
            end: 3
        }
    );
    let fragments = accepted.to_ooxml_fragments().expect("serialize accepted");
    let reparsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse accepted");
    assert_eq!(reparsed.comment_anchor_text(2).expect("anchor"), "b");
    let mut rejected = document;
    rejected.reject_revision(1).expect("reject move");
    assert_eq!(rejected.raw_text(), "abc");
    assert_eq!(rejected.comment_anchor_text(2).expect("anchor"), "b");
}

#[test]
fn adjacent_comments_added_right_to_left_stay_disjoint_after_move() {
    let mut document = ReviewDocument::from_text("hello world!").expect("document");
    document
        .add_comment(alice(1, "2024-06-15T09:00:00Z"), "world comment", 0, 6, 11)
        .expect("comment on world");
    document
        .add_comment(bob(2, "2024-06-15T09:01:00Z"), "hello comment", 0, 0, 6)
        .expect("comment on hello");
    assert_eq!(
        document.comment_anchor_text(1).expect("world anchor"),
        "world"
    );
    assert_eq!(
        document.comment_anchor_text(2).expect("hello anchor"),
        "hello "
    );

    document
        .track_move(0, 11, 12, 0, 6, alice(3, "2024-06-15T09:02:00Z"))
        .expect("move ! before world");
    let mut accepted = document.clone();
    accepted.accept_revision(3).expect("accept move");
    assert_eq!(accepted.raw_text(), "hello !world");
    assert_eq!(
        accepted.comment_anchor_text(1).expect("world anchor"),
        "world"
    );
    assert_eq!(
        accepted.comment_anchor_text(2).expect("hello anchor"),
        "hello "
    );
    assert_eq!(
        accepted.comment_anchor(1).expect("world anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 7,
            end: 12
        }
    );
    assert_eq!(
        accepted.comment_anchor(2).expect("hello anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 0,
            end: 6
        }
    );
    let fragments = accepted.to_ooxml_fragments().expect("serialize accepted");
    let reparsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse accepted");
    assert_eq!(
        reparsed.comment_anchor_text(1).expect("world anchor"),
        "world"
    );
    assert_eq!(
        reparsed.comment_anchor_text(2).expect("hello anchor"),
        "hello "
    );

    let mut rejected = document;
    rejected.reject_revision(3).expect("reject move");
    assert_eq!(rejected.raw_text(), "hello world!");
    assert_eq!(
        rejected.comment_anchor_text(1).expect("world anchor"),
        "world"
    );
    assert_eq!(
        rejected.comment_anchor_text(2).expect("hello anchor"),
        "hello "
    );
}

#[test]
fn moving_text_past_collapsed_nested_comment_stays_outside_both_threads() {
    let mut document = ReviewDocument::from_text("abc").expect("document");
    document
        .add_comment(alice(1, "2024-06-15T09:00:00Z"), "outer", 0, 0, 2)
        .expect("outer comment");
    document
        .add_comment(bob(2, "2024-06-15T09:01:00Z"), "inner", 0, 0, 1)
        .expect("inner comment");
    document
        .track_deletion(0, 0, 1, alice(3, "2024-06-15T09:02:00Z"))
        .expect("delete a");
    document.accept_revision(3).expect("accept deletion");
    assert_eq!(document.raw_text(), "bc");
    assert_eq!(document.comment_anchor_text(1).expect("outer anchor"), "b");
    assert_eq!(
        document
            .comment_anchor_text(2)
            .expect("inner collapsed anchor"),
        ""
    );

    document
        .track_move(0, 1, 2, 0, 0, alice(4, "2024-06-15T09:03:00Z"))
        .expect("move c before b");
    let mut accepted = document.clone();
    accepted.accept_revision(4).expect("accept move");
    accepted.validate().expect("valid document");
    assert_eq!(accepted.raw_text(), "cb");
    assert_eq!(accepted.comment_anchor_text(1).expect("outer anchor"), "b");
    assert_eq!(
        accepted
            .comment_anchor_text(2)
            .expect("inner collapsed anchor"),
        ""
    );
    assert_eq!(
        accepted.comment_anchor(1).expect("outer anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 1,
            end: 2
        }
    );
    assert_eq!(
        accepted.comment_anchor(2).expect("inner anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 1,
            end: 1
        }
    );
    let fragments = accepted.to_ooxml_fragments().expect("serialize accepted");
    let reparsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse accepted");
    assert_eq!(reparsed.comment_anchor_text(1).expect("outer anchor"), "b");
    assert_eq!(reparsed.comment_anchor_text(2).expect("inner anchor"), "");
}

#[test]
fn moving_text_at_adjacent_comment_boundary_stays_outside_both_comments() {
    let mut document = ReviewDocument::from_text("abc").expect("document");
    document
        .add_comment(alice(1, "2024-06-15T09:00:00Z"), "a", 0, 0, 1)
        .expect("comment on a");
    document
        .add_comment(bob(2, "2024-06-15T09:01:00Z"), "b", 0, 1, 2)
        .expect("comment on b");
    assert_eq!(document.comment_anchor_text(1).expect("a anchor"), "a");
    assert_eq!(document.comment_anchor_text(2).expect("b anchor"), "b");

    document
        .track_move(0, 2, 3, 0, 1, alice(3, "2024-06-15T09:02:00Z"))
        .expect("move c before b");
    let mut accepted = document.clone();
    accepted.accept_revision(3).expect("accept move");
    accepted.validate().expect("valid document");
    assert_eq!(accepted.raw_text(), "acb");
    assert_eq!(accepted.comment_anchor_text(1).expect("a anchor"), "a");
    assert_eq!(accepted.comment_anchor_text(2).expect("b anchor"), "b");
    assert_eq!(
        accepted.comment_anchor(1).expect("a anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 0,
            end: 1
        }
    );
    assert_eq!(
        accepted.comment_anchor(2).expect("b anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 2,
            end: 3
        }
    );
    let fragments = accepted.to_ooxml_fragments().expect("serialize accepted");
    let reparsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse accepted");
    assert_eq!(reparsed.comment_anchor_text(1).expect("a anchor"), "a");
    assert_eq!(reparsed.comment_anchor_text(2).expect("b anchor"), "b");
}

#[test]
fn move_from_uses_w_t_not_del_text_and_roundtrips() {
    let crafted = "<w:p><w:moveFromRangeStart w:id=\"10\" w:name=\"m\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"11\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>moved</w:t></w:r></w:moveFrom><w:moveFromRangeEnd w:id=\"10\"/><w:moveToRangeStart w:id=\"12\" w:name=\"m\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveTo w:id=\"13\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>moved</w:t></w:r></w:moveTo><w:moveToRangeEnd w:id=\"12\"/></w:p>";
    let parsed = parse(crafted, "").expect("parse moveFrom with w:t");
    assert_eq!(parsed.raw_text(), "movedmoved");
    let fragments = parsed.to_ooxml_fragments().expect("serialize move");
    assert!(fragments.document_xml.contains(
        "<w:moveFrom w:id=\"11\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t xml:space=\"preserve\">moved</w:t></w:r></w:moveFrom>"
    ));
    assert!(!fragments
        .document_xml
        .contains("<w:moveFrom w:id=\"11\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:delText"));
    let reparsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse move");
    assert_eq!(reparsed, parsed);
    assert_eq!(
        reparsed.to_ooxml_fragments().expect("reserialize"),
        fragments
    );

    let bad = "<w:p><w:moveFromRangeStart w:id=\"10\" w:name=\"m\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveFrom w:id=\"11\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:delText>moved</w:delText></w:r></w:moveFrom><w:moveFromRangeEnd w:id=\"10\"/><w:moveToRangeStart w:id=\"12\" w:name=\"m\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"/><w:moveTo w:id=\"13\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>moved</w:t></w:r></w:moveTo><w:moveToRangeEnd w:id=\"12\"/></w:p>";
    assert!(matches!(
        parse(bad, ""),
        Err(ReviewError::MalformedDocument(_))
    ));
}

#[test]
fn move_ranges_reject_ordinary_content_outside_move_elements() {
    let start = "<w:moveFromRangeStart w:id=\"10\" w:name=\"m\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"/>";
    let from = "<w:moveFrom w:id=\"11\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:moveFrom>";
    let end = "<w:moveFromRangeEnd w:id=\"10\"/>";
    let run = "<w:r><w:t>stray</w:t></w:r>";
    let ins = "<w:ins w:id=\"1\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:t>y</w:t></w:r></w:ins>";
    let del = "<w:del w:id=\"2\" w:author=\"Alice\" w:date=\"2024-06-15T09:00:00Z\"><w:r><w:delText>z</w:delText></w:r></w:del>";
    let cases = [
        format!("<w:p>{start}{run}{from}{end}</w:p>"),
        format!("<w:p>{start}{from}{run}{end}</w:p>"),
        format!("<w:p>{start}{ins}{from}{end}</w:p>"),
        format!("<w:p>{start}{from}{ins}{end}</w:p>"),
        format!("<w:p>{start}{del}{from}{end}</w:p>"),
        format!("<w:p>{start}{from}{del}{end}</w:p>"),
    ];
    for body in cases {
        assert!(
            matches!(parse(&body, ""), Err(ReviewError::MalformedDocument(_))),
            "stray content inside an open move range must fail closed: {body}"
        );
    }
}

#[test]
fn threaded_reply_comments_emit_and_accept_comment_references() {
    let mut document = ReviewDocument::from_text("abcdef").expect("document");
    document
        .add_comment(alice(1, "2024-06-15T09:00:00Z"), "root", 0, 0, 3)
        .expect("root");
    document
        .reply_to_comment(1, bob(2, "2024-06-15T09:01:00Z"), "reply")
        .expect("reply");
    document
        .reply_to_comment(2, alice(3, "2024-06-15T09:02:00Z"), "nested reply")
        .expect("nested reply");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    for id in [1, 2, 3] {
        assert!(
            fragments
                .document_xml
                .contains(&format!("<w:commentReference w:id=\"{id}\"/>")),
            "comment {id} must have a commentReference"
        );
    }
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse threaded comments");
    assert_eq!(parsed, document);
    assert_eq!(parsed.comment(2).expect("reply").parent_id(), Some(1));
    assert_eq!(parsed.comment(3).expect("nested").parent_id(), Some(2));
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);

    let comments = "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:p w14:paraId=\"00000001\"><w:r><w:t>note</w:t></w:r></w:p></w:comment><w:comment w:id=\"2\" w:author=\"B\" w:date=\"2024-06-15T09:01:00Z\"><w:p w14:paraId=\"00000002\"><w:r><w:t>reply</w:t></w:r></w:p></w:comment>";
    let ext =
        "<w15:commentEx w15:paraId=\"00000002\" w15:paraIdParent=\"00000001\" w15:done=\"0\"/>";
    let missing_reply = "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r></w:p>";
    assert!(matches!(
        parse_with_extended(missing_reply, comments, ext),
        Err(ReviewError::MissingCommentReference(2))
    ));
    let with_reply = "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r><w:r><w:commentReference w:id=\"2\"/></w:r></w:p>";
    let parsed = parse_with_extended(with_reply, comments, ext).expect("reply reference accepted");
    assert_eq!(parsed.comment(2).expect("reply").parent_id(), Some(1));
}

#[test]
fn move_auxiliary_ids_skip_comment_ids_and_advance_monotonically() {
    let mut document = ReviewDocument::from_paragraphs(["hello world", "note"]).expect("document");
    document
        .add_comment(alice(2, "2024-06-15T09:00:00Z"), "comment", 1, 0, 1)
        .expect("comment");
    document
        .track_move(0, 6, 11, 0, 0, alice(1, "2024-06-15T08:59:00Z"))
        .expect("move");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert!(fragments
        .document_xml
        .contains("<w:moveTo w:id=\"3\" w:author=\"Alice\" w:date=\"2024-06-15T08:59:00Z\">"));
    assert!(fragments.document_xml.contains(
        "<w:moveFromRangeStart w:id=\"4\" w:name=\"move1\" w:author=\"Alice\" w:date=\"2024-06-15T08:59:00Z\"/>"
    ));
    assert!(fragments
        .document_xml
        .contains("<w:moveToRangeStart w:id=\"5\""));
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);
}

#[test]
fn large_run_properties_are_shared_and_document_token_cap_fails_closed() {
    let filler = "A".repeat(32 * 1024);
    let text = "B".repeat(32 * 1024);
    let xml = format!(
        "<w:p><w:r><w:rPr><w:x w:val=\"{filler}\"/></w:rPr><w:t xml:space=\"preserve\">{text}</w:t></w:r></w:p>"
    );
    let started = std::time::Instant::now();
    let document = parse(&xml, "").expect("large run parses");
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "large run property parsing took {elapsed:?}"
    );
    assert_eq!(document.raw_paragraph_text(0).expect("text"), text);
    let mut properties = document.paragraphs[0]
        .tokens
        .iter()
        .filter_map(|token| match token {
            super::model::Token::Char { properties, .. } => Some(properties),
            _ => None,
        });
    let first = properties.next().expect("first char token");
    assert!(!first.is_empty());
    for property in properties {
        assert!(
            std::sync::Arc::ptr_eq(first, property),
            "run properties must be shared across character tokens"
        );
    }

    let oversized_property = format!(
        "<w:x w:val=\"{}\"/>",
        "A".repeat(super::ooxml::MAX_PROPERTY_XML_BYTES)
    );
    assert!(matches!(
        super::ooxml::normalize_run_properties(&oversized_property),
        Err(ReviewError::InvalidFormatting(_))
    ));
    let huge_text = "C".repeat(super::ooxml::MAX_DOCUMENT_TOKENS + 1);
    let too_big = format!("<w:p><w:r><w:t xml:space=\"preserve\">{huge_text}</w:t></w:r></w:p>");
    assert!(matches!(
        parse(&too_big, ""),
        Err(ReviewError::MalformedDocument(_))
    ));
}

#[test]
fn adjacent_runs_with_identical_large_properties_coalesce_quickly() {
    let overhead = "<w:x w:val=\"\"/>".len();
    let filler = "A".repeat(super::ooxml::MAX_PROPERTY_XML_BYTES - overhead);
    let rpr = format!("<w:rPr><w:x w:val=\"{filler}\"/></w:rPr>");
    let tail = "B".repeat(100_000);
    let body = format!(
        "<w:p><w:r>{rpr}<w:t xml:space=\"preserve\">A</w:t></w:r><w:r>{rpr}<w:t xml:space=\"preserve\">{tail}</w:t></w:r></w:p>"
    );
    let xml = format!("{DOC_OPEN}{body}</w:body>");

    let started = std::time::Instant::now();
    let document = parse(&xml, "").expect("adjacent large-property runs parse");
    let serialized = super::ooxml::serialize_document(&document).expect("serialize");
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "adjacent identical large run properties round trip took {elapsed:?}"
    );
    assert_eq!(
        document.raw_paragraph_text(0).expect("text"),
        format!("A{tail}")
    );
    assert_eq!(serialized.matches("<w:r>").count(), 1);
    assert_eq!(
        serialized.matches("<w:t xml:space=\"preserve\">").count(),
        1
    );

    let shared_properties: std::sync::Arc<str> = {
        let mut properties = document.paragraphs[0]
            .tokens
            .iter()
            .filter_map(|token| match token {
                super::model::Token::Char { properties, .. } => Some(properties),
                _ => None,
            });
        let first = properties.next().expect("first char token");
        assert!(!first.is_empty());
        for property in properties {
            assert!(
                std::sync::Arc::ptr_eq(first, property),
                "identical run properties across runs must share one Arc"
            );
        }
        std::sync::Arc::clone(first)
    };

    let reparsed = parse(&serialized, "").expect("reparse coalesced run");
    assert_eq!(reparsed, document);

    // Force the second run's tokens onto a distinct-but-equal Arc<str> to
    // exercise SpanContext::emit's content-fallback match directly.
    let mut split = document;
    let replacement: std::sync::Arc<str> = std::sync::Arc::from(shared_properties.as_ref());
    let mut first_token = true;
    for token in &mut split.paragraphs[0].tokens {
        if let super::model::Token::Char { properties, .. } = token {
            if first_token {
                first_token = false;
            } else {
                *properties = std::sync::Arc::clone(&replacement);
            }
        }
    }
    let started = std::time::Instant::now();
    let reserialized =
        super::ooxml::serialize_document(&split).expect("serialize distinct property Arcs");
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "distinct-Arc fallback serialization took {elapsed:?}"
    );
    assert_eq!(reserialized, serialized);
}

#[test]
fn chained_comment_replies_parse_and_serialize_linearly() {
    const REPLY_COUNT: u32 = 1000;
    let mut comments = String::from(
        "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:p w14:paraId=\"00000001\"><w:r><w:t>root</w:t></w:r></w:p></w:comment>",
    );
    let mut extended = String::from("<w15:commentEx w15:paraId=\"00000001\" w15:done=\"0\"/>");
    let mut body = String::from(
        "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r>",
    );
    for id in 2..=REPLY_COUNT {
        let parent = id - 1;
        comments.push_str(&format!(
            "<w:comment w:id=\"{id}\" w:author=\"A\" w:date=\"2024-06-15T09:00:00Z\"><w:p w14:paraId=\"{id:08X}\"><w:r><w:t>reply {id}</w:t></w:r></w:p></w:comment>"
        ));
        extended.push_str(&format!(
            "<w15:commentEx w15:paraId=\"{id:08X}\" w15:paraIdParent=\"{parent:08X}\" w15:done=\"0\"/>"
        ));
        body.push_str(&format!("<w:r><w:commentReference w:id=\"{id}\"/></w:r>"));
    }
    body.push_str("</w:p>");
    let document_xml = format!("{DOC_OPEN}{body}</w:body>");
    let comments_xml = format!("{COMMENTS_OPEN}{comments}</w:comments>");
    let extended_xml = format!("{COMMENTS_EX_OPEN}{extended}</w15:commentsEx>");

    let started = std::time::Instant::now();
    let parsed =
        ReviewDocument::from_ooxml_with_extended(&document_xml, &comments_xml, &extended_xml)
            .expect("chained replies parse");
    let fragments = parsed
        .to_ooxml_fragments()
        .expect("chained replies serialize");
    let reparsed =
        ReviewDocument::from_ooxml_fragments(&fragments).expect("chained replies reparse");
    let elapsed = started.elapsed();
    assert_eq!(parsed.comment_count(), REPLY_COUNT as usize);
    assert_eq!(reparsed, parsed);
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "chained reply round trip took {elapsed:?}"
    );
}

#[test]
fn move_accept_relocates_same_paragraph_comment_anchors_and_reject_keeps_source() {
    // Move commented text forward within the same paragraph.
    let mut forward = ReviewDocument::from_text("aa bb cc").expect("document");
    forward
        .add_comment(bob(2, "2024-06-15T09:00:00Z"), "on aa", 0, 0, 2)
        .expect("comment on aa");
    forward
        .add_comment(bob(3, "2024-06-15T09:01:00Z"), "on a0", 0, 0, 1)
        .expect("nested comment on first a");
    forward
        .add_comment(bob(4, "2024-06-15T09:02:00Z"), "on a1", 0, 1, 2)
        .expect("adjacent comment on second a");
    forward
        .track_move(0, 0, 2, 0, 8, alice(1, "2024-06-15T09:03:00Z"))
        .expect("move aa to end");

    let mut accepted = forward.clone();
    accepted.accept_revision(1).expect("accept forward move");
    assert_eq!(accepted.raw_text(), " bb ccaa");
    assert_eq!(accepted.comment_anchor_text(2).expect("aa"), "aa");
    assert_eq!(
        accepted.comment_anchor(2).expect("aa anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 6,
            end: 8
        }
    );
    assert_eq!(accepted.comment_anchor_text(3).expect("a0"), "a");
    assert_eq!(
        accepted.comment_anchor(3).expect("a0 anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 6,
            end: 7
        }
    );
    assert_eq!(accepted.comment_anchor_text(4).expect("a1"), "a");
    assert_eq!(
        accepted.comment_anchor(4).expect("a1 anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 7,
            end: 8
        }
    );
    let fragments = accepted.to_ooxml_fragments().expect("serialize");
    let reparsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse");
    assert_eq!(reparsed, accepted);

    let mut rejected = forward;
    rejected.reject_revision(1).expect("reject forward move");
    assert_eq!(rejected.raw_text(), "aa bb cc");
    assert_eq!(rejected.comment_anchor_text(2).expect("aa"), "aa");
    assert_eq!(
        rejected.comment_anchor(2).expect("aa anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 0,
            end: 2
        }
    );

    // Move commented text backward within the same paragraph.
    let mut backward = ReviewDocument::from_text("aa bb cc").expect("document");
    backward
        .add_comment(bob(2, "2024-06-15T09:00:00Z"), "on cc", 0, 6, 8)
        .expect("comment on cc");
    backward
        .track_move(0, 6, 8, 0, 0, alice(1, "2024-06-15T09:01:00Z"))
        .expect("move cc to start");
    backward.accept_revision(1).expect("accept backward move");
    assert_eq!(backward.raw_text(), "ccaa bb ");
    assert_eq!(backward.comment_anchor_text(2).expect("cc"), "cc");
    assert_eq!(
        backward.comment_anchor(2).expect("cc anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 0,
            end: 2
        }
    );
    let fragments = backward.to_ooxml_fragments().expect("serialize backward");
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse backward"),
        backward
    );
}

#[test]
fn move_accept_relocates_cross_paragraph_comments_and_leaves_partial_overlap_and_boundary_collapsed(
) {
    let mut document = ReviewDocument::from_paragraphs(["abXYZcd", "dest"]).expect("document");
    // Fully inside move source "XYZ" (2..5)
    document
        .add_comment(alice(10, "2024-06-15T09:00:00Z"), "whole", 0, 2, 5)
        .expect("whole comment");
    // Nested inside move source on "Y" (3..4)
    document
        .add_comment(bob(11, "2024-06-15T09:01:00Z"), "inner Y", 0, 3, 4)
        .expect("inner Y comment");
    // Partially overlapping left boundary ("bX" 1..3)
    document
        .add_comment(bob(12, "2024-06-15T09:02:00Z"), "left partial", 0, 1, 3)
        .expect("left partial");
    // Partially overlapping right boundary ("Zc" 4..6)
    document
        .add_comment(bob(13, "2024-06-15T09:03:00Z"), "right partial", 0, 4, 6)
        .expect("right partial");
    // Reply to relocated comment follows its root automatically.
    document
        .reply_to_comment(10, bob(14, "2024-06-15T09:04:00Z"), "reply to whole")
        .expect("reply");

    document
        .track_move(0, 2, 5, 1, 4, alice(20, "2024-06-15T09:05:00Z"))
        .expect("move XYZ to paragraph 1");

    let mut accepted = document.clone();
    accepted
        .accept_revision(20)
        .expect("accept cross-para move");
    assert_eq!(accepted.raw_text(), "abcd\ndestXYZ");
    assert_eq!(
        accepted.comment_anchor(10).expect("whole anchor"),
        CommentAnchor {
            paragraph: 1,
            start: 4,
            end: 7
        }
    );
    assert_eq!(accepted.comment_anchor_text(10).expect("whole"), "XYZ");
    assert_eq!(accepted.comment_anchor_text(14).expect("reply"), "XYZ");
    assert_eq!(
        accepted.comment_anchor(11).expect("inner anchor"),
        CommentAnchor {
            paragraph: 1,
            start: 5,
            end: 6
        }
    );
    assert_eq!(accepted.comment_anchor_text(11).expect("inner"), "Y");
    // Partial overlaps stay on the unmoved source text.
    assert_eq!(
        accepted.comment_anchor(12).expect("left partial anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 1,
            end: 2
        }
    );
    assert_eq!(accepted.comment_anchor_text(12).expect("left"), "b");
    assert_eq!(
        accepted.comment_anchor(13).expect("right partial anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 2,
            end: 3
        }
    );
    assert_eq!(accepted.comment_anchor_text(13).expect("right"), "c");

    let fragments = accepted.to_ooxml_fragments().expect("serialize");
    let reparsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse");
    assert_eq!(reparsed, accepted);

    // Reject keeps everything at source.
    let mut rejected = document;
    rejected
        .reject_revision(20)
        .expect("reject cross-para move");
    assert_eq!(rejected.raw_text(), "abXYZcd\ndest");
    assert_eq!(
        rejected.comment_anchor(10).expect("whole source anchor"),
        CommentAnchor {
            paragraph: 0,
            start: 2,
            end: 5
        }
    );
    assert_eq!(rejected.comment_anchor_text(10).expect("whole"), "XYZ");
}

#[test]
fn move_accept_relocates_strictly_inner_collapsed_comment_but_not_outer_boundary() {
    let mut document = ReviewDocument::from_paragraphs(["aX0Yb", "dest"]).expect("document");
    // Collapsed comment strictly inside move source (between X and Y).
    document
        .add_comment(alice(1, "2024-06-15T09:00:00Z"), "inner collapsed", 0, 2, 3)
        .expect("inner");
    document
        .track_deletion(0, 2, 3, alice(2, "2024-06-15T09:01:00Z"))
        .expect("delete 0");
    document.accept_revision(2).expect("collapse inner comment");
    assert_eq!(document.raw_text(), "aXYb\ndest");
    assert_eq!(document.comment_anchor_text(1).expect("collapsed"), "");

    // Collapsed comment sitting strictly at the outer left boundary (before X).
    document
        .add_comment(bob(3, "2024-06-15T09:02:00Z"), "outer collapsed", 0, 0, 1)
        .expect("outer");
    document
        .track_deletion(0, 0, 1, bob(4, "2024-06-15T09:03:00Z"))
        .expect("delete a");
    document.accept_revision(4).expect("collapse outer comment");
    assert_eq!(document.raw_text(), "XYb\ndest");
    assert_eq!(
        document.comment_anchor(3).expect("outer at 0"),
        CommentAnchor {
            paragraph: 0,
            start: 0,
            end: 0
        }
    );

    // Move "XY" (0..2) to paragraph 1 end (4).
    document
        .track_move(0, 0, 2, 1, 4, alice(5, "2024-06-15T09:04:00Z"))
        .expect("move XY");
    document.accept_revision(5).expect("accept move");
    assert_eq!(document.raw_text(), "b\ndestXY");
    // Inner collapsed comment moved with XY to paragraph 1 offset 5 (between X and Y).
    assert_eq!(
        document.comment_anchor(1).expect("inner moved"),
        CommentAnchor {
            paragraph: 1,
            start: 5,
            end: 5
        }
    );
    // Outer boundary collapsed comment stayed in paragraph 0 at offset 0.
    assert_eq!(
        document.comment_anchor(3).expect("outer stayed"),
        CommentAnchor {
            paragraph: 0,
            start: 0,
            end: 0
        }
    );
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse"),
        document
    );
}

#[test]
fn accept_all_relocates_same_and_cross_paragraph_move_comment_anchors() {
    // Same-paragraph move with wholly-contained and nested comments, plus
    // a cross-paragraph move with wholly-contained, reply, strictly interior
    // collapsed, partial-overlap, and outer-boundary collapsed comments.
    let mut document = ReviewDocument::from_paragraphs(["aa bb cc", "aX0Yb", "dest"]).expect("doc");

    // Paragraph 0: comment on "aa" (0..2) and nested on "a" (0..1).
    document
        .add_comment(bob(1, "2024-06-15T09:00:00Z"), "same-para whole", 0, 0, 2)
        .expect("p0 whole");
    document
        .add_comment(bob(2, "2024-06-15T09:01:00Z"), "same-para inner", 0, 0, 1)
        .expect("p0 inner");

    // Paragraph 1: inner collapsed comment between X and Y.
    document
        .add_comment(alice(3, "2024-06-15T09:02:00Z"), "inner collapsed", 1, 2, 3)
        .expect("inner collapsed");
    document
        .track_deletion(1, 2, 3, alice(4, "2024-06-15T09:03:00Z"))
        .expect("delete 0");
    document.accept_revision(4).expect("collapse inner");
    // Paragraph 1 is now "aXYb".

    // Outer-boundary collapsed comment strictly before X (on "a" at 0..1).
    document
        .add_comment(bob(5, "2024-06-15T09:04:00Z"), "outer collapsed", 1, 0, 1)
        .expect("outer collapsed");
    document
        .track_deletion(1, 0, 1, bob(6, "2024-06-15T09:05:00Z"))
        .expect("delete a");
    document.accept_revision(6).expect("collapse outer");
    // Paragraph 1 is now "XYb".

    // Wholly-contained comment on "XY" (0..2) with a reply.
    document
        .add_comment(alice(7, "2024-06-15T09:06:00Z"), "cross whole", 1, 0, 2)
        .expect("cross whole");
    document
        .reply_to_comment(7, bob(8, "2024-06-15T09:07:00Z"), "reply to cross")
        .expect("reply");
    // Partial overlap extending past the right boundary of "XY" ("Yb", 1..3).
    document
        .add_comment(bob(9, "2024-06-15T09:08:00Z"), "right partial", 1, 1, 3)
        .expect("right partial");

    // Partial overlap on left boundary of a second source? Add one on "dest" -> keep simple:
    // paragraph 1 has "XYb"; move "XY" (0..2) -> paragraph 2 offset 4 ("dest").
    // Add left partial on paragraph 0: " bb" starts at 2, so comment 1..3 overlaps "aa" right edge.
    document
        .add_comment(bob(10, "2024-06-15T09:09:00Z"), "p0 right partial", 0, 1, 3)
        .expect("p0 partial");

    // Move "aa" within paragraph 0 to end (8).
    document
        .track_move(0, 0, 2, 0, 8, alice(20, "2024-06-15T09:10:00Z"))
        .expect("same-para move");
    // Move "XY" from paragraph 1 (0..2) to paragraph 2 end (4).
    document
        .track_move(1, 0, 2, 2, 4, bob(21, "2024-06-15T09:11:00Z"))
        .expect("cross-para move");

    let outcome = document.accept_all();
    assert_eq!(outcome.applied(), &[20, 21]);
    assert_eq!(document.revision_count(), 0);
    assert_eq!(document.raw_text(), " bb ccaa\nb\ndestXY");

    // Same-paragraph move relocated wholly-contained and nested comments.
    assert_eq!(
        document.comment_anchor(1).expect("p0 whole"),
        CommentAnchor {
            paragraph: 0,
            start: 6,
            end: 8
        }
    );
    assert_eq!(
        document.comment_anchor_text(1).expect("p0 whole text"),
        "aa"
    );
    assert_eq!(
        document.comment_anchor(2).expect("p0 inner"),
        CommentAnchor {
            paragraph: 0,
            start: 6,
            end: 7
        }
    );
    assert_eq!(document.comment_anchor_text(2).expect("p0 inner text"), "a");
    // Partial overlap on paragraph 0 stayed on the unmoved space.
    assert_eq!(
        document.comment_anchor(10).expect("p0 partial"),
        CommentAnchor {
            paragraph: 0,
            start: 0,
            end: 1
        }
    );
    assert_eq!(
        document.comment_anchor_text(10).expect("p0 partial text"),
        " "
    );

    // Cross-paragraph move relocated whole comment, reply, and inner collapsed.
    assert_eq!(
        document.comment_anchor(7).expect("cross whole"),
        CommentAnchor {
            paragraph: 2,
            start: 4,
            end: 6
        }
    );
    assert_eq!(
        document.comment_anchor_text(7).expect("cross whole text"),
        "XY"
    );
    assert_eq!(document.comment_anchor_text(8).expect("reply text"), "XY");
    assert_eq!(
        document.comment_anchor(3).expect("inner collapsed"),
        CommentAnchor {
            paragraph: 2,
            start: 5,
            end: 5
        }
    );
    // Outer-boundary collapsed comment and right partial stayed in paragraph 1.
    assert_eq!(
        document.comment_anchor(5).expect("outer stayed"),
        CommentAnchor {
            paragraph: 1,
            start: 0,
            end: 0
        }
    );
    assert_eq!(
        document.comment_anchor(9).expect("right partial stayed"),
        CommentAnchor {
            paragraph: 1,
            start: 0,
            end: 1
        }
    );
    assert_eq!(
        document.comment_anchor_text(9).expect("right partial text"),
        "b"
    );

    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse"),
        document
    );
}

#[test]
fn accept_by_author_relocates_move_comment_anchors_for_author_only() {
    let mut document = ReviewDocument::from_paragraphs(["aa bb", "cc dd", "end"]).expect("doc");
    document
        .add_comment(bob(1, "2024-06-15T09:00:00Z"), "on aa", 0, 0, 2)
        .expect("comment aa");
    document
        .add_comment(alice(2, "2024-06-15T09:01:00Z"), "on cc", 1, 0, 2)
        .expect("comment cc");
    document
        .track_move(0, 0, 2, 2, 3, alice(10, "2024-06-15T09:02:00Z"))
        .expect("alice move aa");
    document
        .track_move(1, 0, 2, 1, 5, bob(11, "2024-06-15T09:03:00Z"))
        .expect("bob move cc");

    let outcome = document
        .accept_by_author(&Author::new("Alice").expect("alice"))
        .expect("accept Alice");
    assert_eq!(outcome.applied(), &[10]);
    assert!(document.revision(10).is_none());
    assert!(document.revision(11).is_some());

    // Alice's moved comment followed "aa" to paragraph 2.
    assert_eq!(
        document.comment_anchor(1).expect("aa moved"),
        CommentAnchor {
            paragraph: 2,
            start: 3,
            end: 5
        }
    );
    assert_eq!(document.comment_anchor_text(1).expect("aa text"), "aa");
    // Bob's pending move and its comment stayed at paragraph 1 source.
    assert_eq!(
        document.comment_anchor(2).expect("cc still at source"),
        CommentAnchor {
            paragraph: 1,
            start: 0,
            end: 2
        }
    );
    assert_eq!(document.comment_anchor_text(2).expect("cc text"), "cc");

    let fragments = document.to_ooxml_fragments().expect("serialize");
    let reparsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse");
    assert_eq!(reparsed, document);
}

#[test]
fn unaccepted_move_with_inner_comment_markers_roundtrips_ooxml() {
    let mut document = ReviewDocument::from_paragraphs(["aX0YZb", "dest"]).expect("doc");
    document
        .add_comment(alice(1, "2024-06-15T09:00:00Z"), "inner collapsed", 0, 2, 3)
        .expect("inner collapsed");
    document
        .track_deletion(0, 2, 3, alice(2, "2024-06-15T09:01:00Z"))
        .expect("delete 0");
    document.accept_revision(2).expect("collapse inner");
    // Paragraph 0 is now "aXYZb"; comment 3 spans "Y" (2..3) strictly inside "XYZ" (1..4).
    document
        .add_comment(bob(3, "2024-06-15T09:02:00Z"), "inner span", 0, 2, 3)
        .expect("inner span");
    document
        .reply_to_comment(3, alice(4, "2024-06-15T09:03:00Z"), "inner reply")
        .expect("inner reply");
    document
        .track_move(0, 1, 4, 1, 4, alice(5, "2024-06-15T09:04:00Z"))
        .expect("move XYZ");

    let fragments = document.to_ooxml_fragments().expect("serialize unaccepted");
    let move_from_start = fragments
        .document_xml
        .find("<w:moveFrom ")
        .expect("moveFrom start");
    let move_from_end = fragments.document_xml[move_from_start..]
        .find("</w:moveFrom>")
        .expect("moveFrom end")
        + move_from_start;
    let move_from_xml = &fragments.document_xml[move_from_start..move_from_end];
    assert!(
        move_from_xml.contains("<w:commentRangeStart w:id=\"1\"/>")
            && move_from_xml.contains("<w:commentRangeEnd w:id=\"1\"/>"),
        "expected inner collapsed comment markers inside w:moveFrom: {move_from_xml}"
    );
    assert!(
        move_from_xml.contains("<w:commentRangeStart w:id=\"3\"/>")
            && move_from_xml.contains("<w:commentRangeEnd w:id=\"3\"/>")
            && move_from_xml.contains("<w:commentReference w:id=\"4\"/>"),
        "expected inner span comment markers and reply reference inside w:moveFrom: {move_from_xml}"
    );

    let reparsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse unaccepted");
    assert_eq!(reparsed, document);
    assert_eq!(
        reparsed.to_ooxml_fragments().expect("reserialize"),
        fragments
    );

    // Accepting the reparsed document relocates both inner comments.
    let mut accepted = reparsed;
    accepted.accept_all();
    assert_eq!(accepted.raw_text(), "ab\ndestXYZ");
    assert_eq!(
        accepted.comment_anchor(1).expect("inner collapsed moved"),
        CommentAnchor {
            paragraph: 1,
            start: 5,
            end: 5
        }
    );
    assert_eq!(
        accepted.comment_anchor(3).expect("inner span moved"),
        CommentAnchor {
            paragraph: 1,
            start: 5,
            end: 6
        }
    );
    assert_eq!(accepted.comment_anchor_text(3).expect("span text"), "Y");
    assert_eq!(accepted.comment_anchor_text(4).expect("reply text"), "Y");
}

#[test]
fn accept_all_and_accept_by_author_agree_when_comment_spans_delete_and_move() {
    for (delete_id, move_id) in [(1, 2), (2, 1)] {
        let mut document = ReviewDocument::from_text("abc").expect("doc");
        document
            .add_comment(alice(10, "2024-06-15T09:00:00Z"), "on ab", 0, 0, 2)
            .expect("comment ab");
        document
            .track_deletion(0, 0, 1, alice(delete_id, "2024-06-15T09:01:00Z"))
            .expect("delete a");
        document
            .track_move(0, 1, 2, 0, 3, alice(move_id, "2024-06-15T09:02:00Z"))
            .expect("move b after c");

        let mut accepted_all = document.clone();
        let all_outcome = accepted_all.accept_all();
        assert_eq!(all_outcome.applied(), &[1, 2]);
        assert_eq!(all_outcome.cascade_removed(), &[] as &[u32]);

        let mut accepted_author = document;
        let author_outcome = accepted_author
            .accept_by_author(&Author::new("Alice").expect("alice"))
            .expect("accept Alice");
        assert_eq!(author_outcome.applied(), &[1, 2]);
        assert_eq!(author_outcome.cascade_removed(), &[] as &[u32]);

        let expected_anchor = CommentAnchor {
            paragraph: 0,
            start: 1,
            end: 2,
        };
        assert_eq!(
            accepted_all.raw_text(),
            "cb",
            "order delete={delete_id}, move={move_id}"
        );
        assert_eq!(
            accepted_author.raw_text(),
            "cb",
            "order delete={delete_id}, move={move_id}"
        );
        assert_eq!(
            accepted_all.comment_anchor(10).expect("all anchor"),
            expected_anchor,
            "order delete={delete_id}, move={move_id}"
        );
        assert_eq!(
            accepted_author.comment_anchor(10).expect("author anchor"),
            expected_anchor,
            "order delete={delete_id}, move={move_id}"
        );
        assert_eq!(
            accepted_all
                .comment_anchor_text(10)
                .expect("all anchor text"),
            "b"
        );
        assert_eq!(
            accepted_author
                .comment_anchor_text(10)
                .expect("author anchor text"),
            "b"
        );
        assert_eq!(accepted_all, accepted_author);
    }
}

#[test]
fn accept_all_and_accept_by_author_agree_when_comment_spans_adjacent_moves() {
    let mut document = ReviewDocument::from_text("abX").expect("doc");
    document
        .add_comment(alice(10, "2024-06-15T09:00:00Z"), "on ab", 0, 0, 2)
        .expect("comment ab");
    document
        .track_move(0, 0, 1, 0, 3, alice(1, "2024-06-15T09:01:00Z"))
        .expect("move a to end");
    // Raw text is now "abXa"; move "b" (1..2) after the moved "a" (4).
    document
        .track_move(0, 1, 2, 0, 4, alice(2, "2024-06-15T09:02:00Z"))
        .expect("move b to end");

    let mut accepted_all = document.clone();
    let all_outcome = accepted_all.accept_all();
    assert_eq!(all_outcome.applied(), &[1, 2]);
    assert_eq!(all_outcome.cascade_removed(), &[] as &[u32]);

    let mut accepted_author = document;
    let author_outcome = accepted_author
        .accept_by_author(&Author::new("Alice").expect("alice"))
        .expect("accept Alice");
    assert_eq!(author_outcome.applied(), &[1, 2]);
    assert_eq!(author_outcome.cascade_removed(), &[] as &[u32]);

    let expected_anchor = CommentAnchor {
        paragraph: 0,
        start: 2,
        end: 3,
    };
    assert_eq!(accepted_all.raw_text(), "Xab");
    assert_eq!(accepted_author.raw_text(), "Xab");
    assert_eq!(
        accepted_all.comment_anchor(10).expect("all anchor"),
        expected_anchor
    );
    assert_eq!(
        accepted_author.comment_anchor(10).expect("author anchor"),
        expected_anchor
    );
    assert_eq!(
        accepted_all
            .comment_anchor_text(10)
            .expect("all anchor text"),
        "b"
    );
    assert_eq!(
        accepted_author
            .comment_anchor_text(10)
            .expect("author anchor text"),
        "b"
    );
    assert_eq!(accepted_all, accepted_author);
}
