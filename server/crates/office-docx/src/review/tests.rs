//! Unit tests for the B04 review model.

use super::*;
use crate::package::WML_NS;

const DOC_OPEN: &str =
    "<w:body xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">";
const COMMENTS_OPEN: &str =
    "<w:comments xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">";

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
        "2026-12-23T19:50:00Z",
        "2024-02-29T00:00:00Z",
        "2000-02-29T23:59:59.123456789Z",
        "2026-01-01T00:00:00.0Z",
    ] {
        assert_eq!(
            TimestampUtc::new(good).expect("valid timestamp").as_str(),
            good
        );
    }
    for bad in [
        "",
        "2026-12-23",
        "2026-12-23T19:50:00",
        "2026-12-23T19:50:00+00:00",
        "2026-12-23t19:50:00z",
        "2026-13-01T00:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2025-02-29T00:00:00Z",
        "2026-02-29T00:00:00Z",
        "2026-12-23T24:00:00Z",
        "2026-12-23T19:60:00Z",
        "2026-12-23T19:50:60Z",
        "2026-12-23T19:50:00.Z",
        "2026-12-23T19:50:00.1234567890Z",
        "2026-12-23T19:50:00.12aZ",
        "2026-1-23T19:50:00Z",
        "2026-12-23T19:50:00Z ",
        "２０２６-12-23T19:50:00Z",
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
    let timestamp = TimestampUtc::new("2026-12-23T09:00:00Z").expect("timestamp");
    let attribution = Attribution::new(7, author.clone(), timestamp.clone());
    assert_eq!(attribution.id(), 7);
    assert_eq!(attribution.author(), &author);
    assert_eq!(attribution.timestamp_utc(), &timestamp);
    assert_eq!(attribution.author().to_string(), "Alice");
    assert_eq!(
        attribution.timestamp_utc().to_string(),
        "2026-12-23T09:00:00Z"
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
        .track_insertion(0, 2, "XY", alice(1, "2026-12-23T09:00:00Z"))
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
    assert_eq!(revision.timestamp_utc().as_str(), "2026-12-23T09:00:00Z");

    let before = document.clone();
    assert_eq!(
        document.track_insertion(0, 2, "", bob(2, "2026-12-23T09:01:00Z")),
        Err(ReviewError::EmptyText)
    );
    assert_eq!(document, before);
    assert_eq!(
        document.track_insertion(0, 2, "Z", alice(1, "2026-12-23T09:00:00Z")),
        Err(ReviewError::DuplicateRevisionId(1))
    );
    assert_eq!(document, before);
    assert_eq!(
        document.track_insertion(0, 99, "Z", bob(2, "2026-12-23T09:01:00Z")),
        Err(ReviewError::PositionOutOfRange {
            paragraph: 0,
            index: 99,
            count: 6
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.track_insertion(5, 0, "Z", bob(2, "2026-12-23T09:01:00Z")),
        Err(ReviewError::ParagraphOutOfRange { index: 5, count: 1 })
    );
    assert_eq!(document, before);
}

#[test]
fn track_deletion_views_span_and_atomic_errors() {
    let mut document = ReviewDocument::from_text("abcdef").expect("document");
    document
        .track_deletion(0, 1, 4, bob(10, "2026-12-23T10:00:00Z"))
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
        document.track_deletion(0, 2, 2, alice(11, "2026-12-23T10:01:00Z")),
        Err(ReviewError::EmptyRange {
            paragraph: 0,
            start: 2,
            end: 2
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.track_deletion(0, 5, 2, alice(11, "2026-12-23T10:01:00Z")),
        Err(ReviewError::EmptyRange {
            paragraph: 0,
            start: 5,
            end: 2
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.track_deletion(0, 0, 7, alice(11, "2026-12-23T10:01:00Z")),
        Err(ReviewError::RangeOutOfRange {
            paragraph: 0,
            start: 0,
            end: 7,
            count: 6
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.track_deletion(0, 0, 1, bob(10, "2026-12-23T10:00:00Z")),
        Err(ReviewError::DuplicateRevisionId(10))
    );
    assert_eq!(document, before);
}

#[test]
fn insertion_strictly_inside_revision_inherits_parent_annotation() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "XY", alice(1, "2026-12-23T09:00:00Z"))
        .expect("outer");
    // Raw text: a X Y b. Inserting between X and Y is strictly inside rev 1.
    document
        .track_insertion(0, 2, "Z", alice(2, "2026-12-23T09:01:00Z"))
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
        .track_insertion(0, 1, "XY", alice(1, "2026-12-23T09:00:00Z"))
        .expect("outer");
    let before = document.clone();
    assert_eq!(
        document.track_insertion(0, 2, "Z", bob(2, "2026-12-23T09:01:00Z")),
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
        .track_deletion(0, 1, 3, alice(1, "2026-12-23T09:00:00Z"))
        .expect("delete");
    document
        .track_insertion(0, 2, "X", alice(2, "2026-12-23T09:01:00Z"))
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
        .track_deletion(0, 1, 3, alice(1, "2026-12-23T09:00:00Z"))
        .expect("delete");
    let before = document.clone();
    assert_eq!(
        document.track_insertion(0, 2, "X", bob(2, "2026-12-23T09:01:00Z")),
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
fn deletion_inside_insertion_is_nested_and_roundtrips() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "cd", alice(1, "2026-12-23T09:00:00Z"))
        .expect("insert");
    document
        .track_deletion(0, 1, 2, bob(2, "2026-12-23T09:01:00Z"))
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
fn equal_range_revisions_are_nested_and_roundtrip() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "X", alice(1, "2026-12-23T09:00:00Z"))
        .expect("insert");
    document
        .track_deletion(0, 1, 2, bob(2, "2026-12-23T09:01:00Z"))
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
        .track_insertion(0, 1, "XXX", alice(1, "2026-12-23T09:00:00Z"))
        .expect("insert");
    // Raw text: a X X X b c d e f. Rev 1 covers char indices 1..4.
    // Deleting raw chars 2..5 overlaps 1..4 without containment.
    let before = document.clone();
    let error = document
        .track_deletion(0, 2, 5, bob(2, "2026-12-23T09:01:00Z"))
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
        .track_deletion(0, 1, 4, alice(1, "2026-12-23T09:00:00Z"))
        .expect("delete");
    let before = document.clone();
    let error = document
        .track_deletion(0, 3, 6, bob(2, "2026-12-23T09:01:00Z"))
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
fn nested_deletion_ranges_are_allowed() {
    let mut document = ReviewDocument::from_text("abcdef").expect("document");
    document
        .track_deletion(0, 1, 5, alice(1, "2026-12-23T09:00:00Z"))
        .expect("outer");
    document
        .track_deletion(0, 2, 4, bob(2, "2026-12-23T09:01:00Z"))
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
        .track_insertion(0, 4, " plus", alice(1, "2026-12-23T09:00:00Z"))
        .expect("insert");
    document
        .track_deletion(0, 0, 4, bob(2, "2026-12-23T09:01:00Z"))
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
        .track_insertion(0, 4, "very ", alice(1, "2026-12-23T09:00:00Z"))
        .expect("alice insert");
    document
        .track_insertion(0, 15, "brown ", bob(2, "2026-12-23T09:01:00Z"))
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
fn reject_by_author_cascades_only_nested_revisions_and_reports_them() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "XY", alice(1, "2026-12-23T09:00:00Z"))
        .expect("alice insert");
    document
        .track_deletion(0, 1, 2, bob(2, "2026-12-23T09:01:00Z"))
        .expect("bob delete inside alice insert");
    document
        .track_insertion(0, 0, "P", alice(3, "2026-12-23T09:02:00Z"))
        .expect("alice separate insert");
    assert_eq!(document.raw_text(), "PaXYb");
    let outcome = document
        .reject_by_author(&Author::new("Alice").expect("author"))
        .expect("reject alice");
    assert_eq!(outcome.applied(), &[1, 3]);
    assert_eq!(outcome.cascade_removed(), &[2]);
    assert_eq!(document.raw_text(), "ab");
    assert_eq!(document.revision_count(), 0);
}

#[test]
fn by_author_same_author_nested_revisions_are_all_applied_without_false_cascade() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "XY", alice(1, "2026-12-23T09:00:00Z"))
        .expect("outer insert");
    document
        .track_insertion(0, 2, "Z", alice(2, "2026-12-23T09:01:00Z"))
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
fn cascading_accept_deletion_removes_nested_insertion_and_reports_it() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "X", alice(1, "2026-12-23T09:00:00Z"))
        .expect("insert");
    document
        .track_deletion(0, 1, 2, bob(2, "2026-12-23T09:01:00Z"))
        .expect("delete inserted text");
    let outcome = document.accept_revision(2).expect("accept deletion");
    assert_eq!(outcome.applied(), &[2]);
    assert_eq!(outcome.cascade_removed(), &[1]);
    assert_eq!(document.raw_text(), "ab");
    assert_eq!(document.revision_count(), 0);
    assert_eq!(document.accepted_text(), "ab");
}

#[test]
fn reject_outer_insertion_removes_nested_revisions() {
    let mut document = ReviewDocument::from_text("ab").expect("document");
    document
        .track_insertion(0, 1, "XY", alice(1, "2026-12-23T09:00:00Z"))
        .expect("outer");
    document
        .track_deletion(0, 1, 2, bob(2, "2026-12-23T09:01:00Z"))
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
            alice(1, "2026-12-23T09:00:00Z"),
            "Clarify scope.",
            0,
            start,
            end,
        )
        .expect("comment");
    document
        .track_insertion(0, 9, "fair ", bob(2, "2026-12-23T09:01:00Z"))
        .expect("insert");
    document
        .track_deletion(0, 0, 8, alice(3, "2026-12-23T09:02:00Z"))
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
    assert_eq!(
        accepted.comment_anchor_text(1).expect("anchor"),
        "fair terms"
    );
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
            alice(1, "2026-12-23T09:00:00Z"),
            "Define Goods.",
            0,
            goods.0,
            goods.1,
        )
        .expect("comment 1");
    document
        .add_comment(
            alice(2, "2026-12-23T09:01:00Z"),
            "Which Supplier?",
            0,
            supplier.0,
            supplier.1,
        )
        .expect("comment 2");
    document
        .add_comment(
            alice(3, "2026-12-23T09:02:00Z"),
            "Deliver how?",
            0,
            deliver.0,
            deliver.1,
        )
        .expect("comment 3");
    document
        .reply_to_comment(1, bob(4, "2026-12-23T10:00:00Z"), "Section 1.1 defines it.")
        .expect("reply 4");
    document
        .reply_to_comment(4, alice(5, "2026-12-23T10:01:00Z"), "Confirmed.")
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
        "2026-12-23T10:00:00Z"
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
        .reply_to_comment(1, bob(6, "2026-12-23T10:02:00Z"), "Noted.")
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
        .track_insertion(0, 2, "XYZ", alice(1, "2026-12-23T09:00:00Z"))
        .expect("insert");
    // Raw text: abXYZcdef. Anchor "YZcd" starts inside the insertion wrapper
    // and ends outside it.
    let (start, end) = char_range("abXYZcdef", "YZcd");
    document
        .add_comment(
            bob(2, "2026-12-23T09:01:00Z"),
            "Spans insertion boundary.",
            0,
            start,
            end,
        )
        .expect("comment");
    assert_eq!(document.comment_anchor_text(2).expect("anchor"), "YZcd");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert!(fragments.document_xml.contains(
        "<w:ins w:id=\"1\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t xml:space=\"preserve\">X</w:t></w:r><w:commentRangeStart w:id=\"2\"/>"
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
        .add_comment(alice(1, "2026-12-23T09:00:00Z"), "whole paragraph", 0, 0, 3)
        .expect("comment");
    document
        .track_deletion(0, 0, 3, bob(2, "2026-12-23T09:01:00Z"))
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
        document.add_comment(alice(1, "2026-12-23T09:00:00Z"), "", 0, 0, 5),
        Err(ReviewError::EmptyCommentBody)
    );
    assert_eq!(document, before);
    assert_eq!(
        document.add_comment(alice(1, "2026-12-23T09:00:00Z"), "x", 0, 3, 3),
        Err(ReviewError::EmptyRange {
            paragraph: 0,
            start: 3,
            end: 3
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.add_comment(alice(1, "2026-12-23T09:00:00Z"), "x", 0, 0, 9),
        Err(ReviewError::RangeOutOfRange {
            paragraph: 0,
            start: 0,
            end: 9,
            count: 5
        })
    );
    assert_eq!(document, before);
    assert_eq!(
        document.add_comment(alice(1, "2026-12-23T09:00:00Z"), "x", 4, 0, 1),
        Err(ReviewError::ParagraphOutOfRange { index: 4, count: 1 })
    );
    assert_eq!(document, before);
    document
        .add_comment(alice(1, "2026-12-23T09:00:00Z"), "ok", 0, 0, 1)
        .expect("comment");
    let with_comment = document.clone();
    assert_eq!(
        document.add_comment(alice(1, "2026-12-23T09:01:00Z"), "dup", 0, 0, 1),
        Err(ReviewError::DuplicateCommentId(1))
    );
    assert_eq!(document, with_comment);
    assert_eq!(
        document.reply_to_comment(9, bob(2, "2026-12-23T09:01:00Z"), "orphan"),
        Err(ReviewError::CommentNotFound(9))
    );
    assert_eq!(document, with_comment);
    assert_eq!(
        document.reply_to_comment(1, bob(2, "2026-12-23T09:01:00Z"), ""),
        Err(ReviewError::EmptyCommentBody)
    );
    assert_eq!(document, with_comment);
    assert_eq!(
        document.reply_to_comment(1, alice(1, "2026-12-23T09:01:00Z"), "dup"),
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
            alice(1, "2026-12-23T09:00:00Z"),
            "Question the deletion.",
            0,
            deleted.0,
            deleted.1,
        )
        .expect("comment on deleted text");
    document
        .add_comment(
            alice(2, "2026-12-23T09:01:00Z"),
            "Keep this.",
            0,
            second_start,
            second_start + 4,
        )
        .expect("sibling comment");
    document
        .track_deletion(0, deleted.0, deleted.1, bob(3, "2026-12-23T09:02:00Z"))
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
fn overlapping_and_nested_comments_roundtrip() {
    let mut document = ReviewDocument::from_text("abcdef").expect("document");
    document
        .add_comment(alice(1, "2026-12-23T09:00:00Z"), "first", 0, 0, 4)
        .expect("c1");
    document
        .add_comment(bob(2, "2026-12-23T09:01:00Z"), "second", 0, 1, 3)
        .expect("c2");
    document
        .add_comment(alice(3, "2026-12-23T09:02:00Z"), "third", 0, 2, 6)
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
            attr(1, "A & B <\"'>", "2026-12-23T09:00:00Z"),
            "Line 1 & <not a tag>\nLine 2 \"quoted\"",
            0,
            0,
            4,
        )
        .expect("comment");
    document
        .reply_to_comment(
            1,
            attr(2, "审阅者 & Co", "2026-12-23T09:01:00Z"),
            "Reply <ok>",
        )
        .expect("reply");
    document
        .track_insertion(
            1,
            6,
            " & <inserted>",
            attr(3, "A & B", "2026-12-23T09:02:00Z"),
        )
        .expect("insert");
    document
        .track_deletion(1, 0, 6, attr(4, "审阅者 & Co", "2026-12-23T09:03:00Z"))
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
    assert!(fragments.comments_xml.contains("w:parent=\"1\""));
    assert!(fragments.comments_xml.contains("w:resolved=\"true\""));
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
        format!("<w:comments xmlns:w=\"{WML_NS}\"></w:comments>")
    );
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&fragments).expect("parse"),
        document
    );
}

fn parse(doc_body: &str, comments_body: &str) -> Result<ReviewDocument, ReviewError> {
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
    ReviewDocument::from_ooxml(&document_xml, &comments_xml)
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
        parse("<w:p><w:r><w:tab/></w:r></w:p>", ""),
        Err(ReviewError::UnsupportedElement(_))
    ));
    assert!(matches!(
        parse("<w:p><w:r><w:t>ok</w:t><w:t>second</w:t></w:r></w:p>", ""),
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
            "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:p/></w:comment>"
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
    let valid = "<w:p><w:r><w:t>a</w:t></w:r><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>b</w:t></w:r></w:ins></w:p>";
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
            "<w:p><w:ins w:id=\"1\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>b</w:t></w:r></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::MalformedDocument(_))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"x\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>b</w:t></w:r></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::MalformedDocument(_))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:author=\"\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>b</w:t></w:r></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::InvalidAuthor(_))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23\"><w:r><w:t>b</w:t></w:r></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::InvalidTimestamp(_))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"/></w:p>",
            comments
        ),
        Err(ReviewError::EmptyRevision(1))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:commentRangeStart w:id=\"9\"/></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::EmptyRevision(1))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>b</w:t></w:r></w:ins><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>c</w:t></w:r></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::DuplicateRevisionId(1))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:del w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>b</w:t></w:r></w:del></w:p>",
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
            "<w:p><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\" w:extra=\"x\"><w:r><w:t>b</w:t></w:r></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::MalformedDocument(_))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:ins w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>b</w:t></w:r><w:move/></w:ins></w:p>",
            comments
        ),
        Err(ReviewError::UnsupportedElement(_))
    ));
}

#[test]
fn parser_rejects_comment_marker_and_reference_errors() {
    let comment1 = "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:p><w:r><w:t>note</w:t></w:r></w:p></w:comment>";
    let reply1 = "<w:comment w:id=\"2\" w:author=\"B\" w:date=\"2026-12-23T09:01:00Z\" w:parent=\"1\"><w:p><w:r><w:t>reply</w:t></w:r></w:p></w:comment>";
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
    // Reply must not have markers or references.
    assert!(matches!(
        parse(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r><w:commentRangeStart w:id=\"2\"/><w:commentRangeEnd w:id=\"2\"/></w:p>",
            &format!("{comment1}{reply1}")
        ),
        Err(ReviewError::UnexpectedCommentMarker(2))
    ));
    assert!(matches!(
        parse(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r><w:r><w:commentReference w:id=\"2\"/></w:r></w:p>",
            &format!("{comment1}{reply1}")
        ),
        Err(ReviewError::UnexpectedCommentReference(2))
    ));
    // Reply without parent -> UnknownCommentParent.
    assert!(matches!(
        parse(
            &format!("<w:p>{markers}</w:p>"),
            "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:p><w:r><w:t>note</w:t></w:r></w:p></w:comment><w:comment w:id=\"2\" w:author=\"B\" w:date=\"2026-12-23T09:01:00Z\" w:parent=\"9\"><w:p><w:r><w:t>reply</w:t></w:r></w:p></w:comment>"
        ),
        Err(ReviewError::UnknownCommentParent {
            comment_id: 2,
            parent_id: 9
        })
    ));
    // Parent cycle.
    assert!(matches!(
        parse(
            &format!("<w:p>{markers}</w:p>"),
            "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\" w:parent=\"2\"><w:p><w:r><w:t>one</w:t></w:r></w:p></w:comment><w:comment w:id=\"2\" w:author=\"B\" w:date=\"2026-12-23T09:01:00Z\" w:parent=\"1\"><w:p><w:r><w:t>two</w:t></w:r></w:p></w:comment>"
        ),
        Err(ReviewError::CommentCycle(1))
    ));
    // Duplicate comment id.
    assert!(matches!(
        parse(
            &format!("<w:p>{markers}</w:p>"),
            &format!("{comment1}{comment1}")
        ),
        Err(ReviewError::DuplicateCommentId(1))
    ));
    // Invalid resolved value and missing required attributes.
    assert!(matches!(
        parse(
            &format!("<w:p>{markers}</w:p>"),
            "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\" w:resolved=\"maybe\"><w:p><w:r><w:t>note</w:t></w:r></w:p></w:comment>"
        ),
        Err(ReviewError::MalformedComments(_))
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
            "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:p><w:r><w:t xml:space=\"collapse\">note</w:t></w:r></w:p></w:comment>"
        ),
        Err(ReviewError::MalformedComments(_))
    ));
}

#[test]
fn parser_rejects_empty_comment_body() {
    let comment = "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:p><w:r><w:t xml:space=\"preserve\"></w:t></w:r></w:p></w:comment>";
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
        .track_insertion(0, 1, "XY", alice(1, "2026-12-23T09:00:00Z"))
        .expect("insert");
    document
        .track_deletion(0, 1, 2, bob(2, "2026-12-23T09:01:00Z"))
        .expect("delete");
    document
        .add_comment(alice(3, "2026-12-23T09:02:00Z"), "note", 0, 0, 1)
        .expect("comment");
    document
        .reply_to_comment(3, bob(4, "2026-12-23T09:03:00Z"), "reply")
        .expect("reply");
    document.resolve_comment(3).expect("resolve");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert_eq!(
        fragments.document_xml,
        format!(
            "<w:body xmlns:w=\"{WML_NS}\"><w:p><w:commentRangeStart w:id=\"3\"/><w:r><w:t xml:space=\"preserve\">a</w:t></w:r><w:commentRangeEnd w:id=\"3\"/><w:r><w:commentReference w:id=\"3\"/></w:r><w:ins w:id=\"1\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:del w:id=\"2\" w:author=\"Bob\" w:date=\"2026-12-23T09:01:00Z\"><w:r><w:delText xml:space=\"preserve\">X</w:delText></w:r></w:del><w:r><w:t xml:space=\"preserve\">Y</w:t></w:r></w:ins><w:r><w:t xml:space=\"preserve\">b</w:t></w:r></w:p></w:body>"
        )
    );
    assert_eq!(
        fragments.comments_xml,
        format!(
            "<w:comments xmlns:w=\"{WML_NS}\"><w:comment w:id=\"3\" w:author=\"Alice\" w:date=\"2026-12-23T09:02:00Z\" w:resolved=\"true\"><w:p><w:r><w:t xml:space=\"preserve\">note</w:t></w:r></w:p></w:comment><w:comment w:id=\"4\" w:author=\"Bob\" w:date=\"2026-12-23T09:03:00Z\" w:parent=\"3\" w:resolved=\"true\"><w:p><w:r><w:t xml:space=\"preserve\">reply</w:t></w:r></w:p></w:comment></w:comments>"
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
            "<w:ins w:id=\"{id}\" w:author=\"{author}\" w:date=\"2026-12-23T09:00:00Z\">"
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
    for index in 1..=(limit + 1) {
        let id = u32::try_from(index).expect("revision id fits in u32");
        document
            .track_insertion(0, index, "XY", alice(id, "2026-12-23T09:00:00Z"))
            .expect("same-author nested insertion");
    }
    assert_eq!(
        document.to_ooxml_fragments(),
        Err(ReviewError::RevisionNestingTooDeep { limit })
    );
}
