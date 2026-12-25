//! Integration tests for the B04 dual-author Word review and tracked-changes
//! model (#1025). All fixtures are synthetic text and fragments; no real
//! documents, credentials, network, database or runtime wiring are involved.

use setjoin_office_docx::review::{
    Attribution, Author, CommentAnchor, FormatChangeScope, FormatChangeTarget, ReviewDocument,
    ReviewError, RevisionKind, RevisionSpan,
};

const WML: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const W14: &str = "http://schemas.microsoft.com/office/word/2010/wordml";
const W15: &str = "http://schemas.microsoft.com/office/word/2012/wordml";
const DOC_OPEN: &str =
    "<w:body xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">";
const COMMENTS_OPEN: &str =
    "<w:comments xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" xmlns:w14=\"http://schemas.microsoft.com/office/word/2010/wordml\">";
const COMMENTS_EX_OPEN: &str =
    "<w15:commentsEx xmlns:w15=\"http://schemas.microsoft.com/office/word/2012/wordml\">";

fn attribution(id: u32, author: &str, timestamp: &str) -> Attribution {
    Attribution::parse(id, author, timestamp).expect("valid attribution")
}

fn char_find(text: &str, needle: &str) -> usize {
    let byte = text.find(needle).expect("needle present");
    text[..byte].chars().count()
}

fn char_range(text: &str, needle: &str) -> (usize, usize) {
    let start = char_find(text, needle);
    (start, start + needle.chars().count())
}

fn parse_fragments(
    document_body: &str,
    comments_body: &str,
) -> Result<ReviewDocument, ReviewError> {
    parse_fragments_ext(document_body, comments_body, "")
}

fn parse_fragments_ext(
    document_body: &str,
    comments_body: &str,
    comments_extended_body: &str,
) -> Result<ReviewDocument, ReviewError> {
    let document_xml = if document_body.starts_with("<w:body") {
        document_body.to_string()
    } else {
        format!("{DOC_OPEN}{document_body}</w:body>")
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
fn two_author_contract_review_relay_end_to_end() {
    let paragraph0 = "The Supplier shall deliver the Goods within 30 days of the Effective Date.";
    let paragraph1 = "Payment is due within 45 days of invoice receipt.";
    let mut document =
        ReviewDocument::from_paragraphs([paragraph0, paragraph1]).expect("synthetic contract");

    // Author A (Alice) drafts comments on both paragraphs.
    let goods = char_range(paragraph0, "Goods");
    document
        .add_comment(
            attribution(1, "Alice", "2026-12-23T09:00:00Z"),
            "Goods should be defined.",
            0,
            goods.0,
            goods.1,
        )
        .expect("Alice comment 1");
    let effective_date = char_range(paragraph0, "Effective Date");
    document
        .add_comment(
            attribution(2, "Alice", "2026-12-23T09:01:00Z"),
            "Check the definition.",
            0,
            effective_date.0,
            effective_date.1,
        )
        .expect("Alice comment 2");
    let days45 = char_range(paragraph1, "45 days");
    document
        .add_comment(
            attribution(3, "Alice", "2026-12-23T09:02:00Z"),
            "Align with section 3.",
            1,
            days45.0,
            days45.1,
        )
        .expect("Alice comment 3");

    // Author B (Bob) replies to Alice's threads.
    document
        .reply_to_comment(
            1,
            attribution(4, "Bob", "2026-12-23T10:00:00Z"),
            "Defined in Section 1.1.",
        )
        .expect("Bob reply 4");
    document
        .reply_to_comment(
            2,
            attribution(5, "Bob", "2026-12-23T10:01:00Z"),
            "Confirmed.",
        )
        .expect("Bob reply 5");

    // Bob replaces "30 days" with a tracked insertion + tracked deletion.
    let days30 = char_range(paragraph0, "30 days");
    document
        .track_insertion(
            0,
            days30.0,
            "fifteen (15) days",
            attribution(100, "Bob", "2026-12-23T10:05:00Z"),
        )
        .expect("Bob insertion 100");
    let raw0 = document.raw_paragraph_text(0).expect("paragraph 0");
    assert_eq!(
        raw0,
        paragraph0.replacen("30 days", "fifteen (15) days30 days", 1)
    );
    let deleted_30 = char_range(&raw0, "30 days");
    document
        .track_deletion(
            0,
            deleted_30.0,
            deleted_30.1,
            attribution(101, "Bob", "2026-12-23T10:06:00Z"),
        )
        .expect("Bob deletion 101");

    // Alice also inserts text at the start of paragraph 1.
    document
        .track_insertion(
            1,
            0,
            "Unless otherwise agreed, ",
            attribution(110, "Alice", "2026-12-23T10:10:00Z"),
        )
        .expect("Alice insertion 110");

    assert_eq!(document.revision_count(), 3);
    assert_eq!(
        document.revision(100).expect("rev 100").kind(),
        RevisionKind::Insert
    );
    assert_eq!(
        document.revision(100).expect("rev 100").author().as_str(),
        "Bob"
    );
    assert_eq!(
        document
            .revision(100)
            .expect("rev 100")
            .timestamp_utc()
            .as_str(),
        "2026-12-23T10:05:00Z"
    );
    assert_eq!(
        document.revision(101).expect("rev 101").kind(),
        RevisionKind::Delete
    );
    assert_eq!(
        document.revision(110).expect("rev 110").author().as_str(),
        "Alice"
    );
    assert_eq!(document.comment_count(), 5);
    assert_eq!(
        document.comment(1).expect("c1").body(),
        "Goods should be defined."
    );
    assert_eq!(document.comment(1).expect("c1").author().as_str(), "Alice");
    assert_eq!(
        document.comment(1).expect("c1").timestamp_utc().as_str(),
        "2026-12-23T09:00:00Z"
    );
    assert_eq!(document.comment(4).expect("c4").parent_id(), Some(1));
    assert_eq!(document.comment(4).expect("c4").author().as_str(), "Bob");

    // Midpoint fragment round trip preserves every revision, comment, reply
    // and anchor exactly.
    let midpoint = document.to_ooxml_fragments().expect("serialize midpoint");
    assert!(midpoint.document_xml.contains("<w:ins "));
    assert!(midpoint.document_xml.contains("<w:del "));
    assert!(!midpoint.comments_xml.contains("w:parent"));
    assert!(!midpoint.comments_xml.contains("w:resolved"));
    assert!(midpoint.comments_xml.contains("w14:paraId=\""));
    assert!(midpoint
        .comments_extended_xml
        .contains("<w15:commentEx w15:paraId=\""));
    assert!(midpoint
        .comments_extended_xml
        .contains("w15:paraIdParent=\""));
    let parsed_midpoint = ReviewDocument::from_ooxml_fragments(&midpoint).expect("parse midpoint");
    assert_eq!(parsed_midpoint, document);
    assert_eq!(
        parsed_midpoint
            .to_ooxml_fragments()
            .expect("reserialize midpoint"),
        midpoint
    );
    assert_eq!(
        parsed_midpoint.comment_anchor(1).expect("anchor 1"),
        CommentAnchor {
            paragraph: 0,
            start: goods.0,
            end: goods.1
        }
    );
    assert_eq!(
        parsed_midpoint
            .comment_anchor_text(4)
            .expect("reply anchor"),
        "Goods"
    );
    assert_eq!(
        parsed_midpoint.comment_anchor_text(2).expect("anchor 2"),
        "Effective Date"
    );
    assert_eq!(
        parsed_midpoint.comment_anchor_text(3).expect("anchor 3"),
        "45 days"
    );
    assert_eq!(
        parsed_midpoint.revision_span(100).expect("span 100"),
        RevisionSpan {
            paragraph: 0,
            start: days30.0,
            end: days30.0 + "fifteen (15) days".chars().count()
        }
    );
    assert_eq!(
        parsed_midpoint.revision_span(101).expect("span 101"),
        RevisionSpan {
            paragraph: 0,
            start: deleted_30.0,
            end: deleted_30.1
        }
    );

    // Relay step 1: Bob's revisions are accepted by author. Alice's pending
    // revision remains untouched.
    let mut relay = parsed_midpoint;
    let bob = Author::new("Bob").expect("Bob");
    let alice = Author::new("Alice").expect("Alice");
    let outcome = relay.accept_by_author(&bob).expect("accept Bob");
    assert_eq!(outcome.applied(), &[100, 101]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(relay.revision_count(), 1);
    assert_eq!(
        relay
            .revision(110)
            .expect("Alice revision")
            .author()
            .as_str(),
        "Alice"
    );
    let expected_accepted0 =
        "The Supplier shall deliver the Goods within fifteen (15) days of the Effective Date.";
    assert_eq!(relay.raw_paragraph_text(0).expect("p0"), expected_accepted0);
    assert_eq!(
        relay.accepted_paragraph_text(0).expect("accepted p0"),
        expected_accepted0
    );
    assert_eq!(
        relay.rejected_paragraph_text(0).expect("rejected p0"),
        expected_accepted0
    );
    assert_eq!(
        relay.raw_paragraph_text(1).expect("p1"),
        format!("Unless otherwise agreed, {paragraph1}")
    );

    // Partial-state round trip still keeps Alice's revision and all comments.
    let partial = relay.to_ooxml_fragments().expect("serialize partial");
    assert!(partial.document_xml.contains("<w:ins w:id=\"110\""));
    assert!(!partial.document_xml.contains("w:id=\"100\""));
    assert!(!partial.document_xml.contains("w:id=\"101\""));
    let parsed_partial = ReviewDocument::from_ooxml_fragments(&partial).expect("parse partial");
    assert_eq!(parsed_partial, relay);
    assert_eq!(parsed_partial.revision_count(), 1);
    assert_eq!(parsed_partial.comment_count(), 5);

    // Relay step 2: Rejecting Alice's edit must preserve Bob's accepted edits
    // and every sibling comment/thread anchor.
    let mut relay = parsed_partial;
    let outcome = relay.reject_by_author(&alice).expect("reject Alice");
    assert_eq!(outcome.applied(), &[110]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(relay.revision_count(), 0);
    assert_eq!(relay.raw_paragraph_text(0).expect("p0"), expected_accepted0);
    assert_eq!(relay.raw_paragraph_text(1).expect("p1"), paragraph1);
    assert_eq!(
        relay.raw_text(),
        format!("{expected_accepted0}\n{paragraph1}")
    );
    assert_eq!(relay.accepted_text(), relay.raw_text());
    assert_eq!(relay.rejected_text(), relay.raw_text());
    assert_eq!(relay.comment_count(), 5);
    assert_eq!(relay.comment_anchor_text(1).expect("c1"), "Goods");
    assert_eq!(relay.comment_anchor_text(2).expect("c2"), "Effective Date");
    assert_eq!(relay.comment_anchor_text(3).expect("c3"), "45 days");
    assert_eq!(relay.comment_anchor_text(4).expect("c4"), "Goods");
    assert_eq!(relay.comment_anchor_text(5).expect("c5"), "Effective Date");
    assert_eq!(relay.comment(5).expect("c5").body(), "Confirmed.");
    assert_eq!(
        relay
            .thread(5)
            .expect("thread")
            .iter()
            .map(|comment| comment.id())
            .collect::<Vec<_>>(),
        vec![2, 5]
    );

    // Final round trip is clean: no revision markers remain and comments keep
    // their ranges and references.
    let final_fragments = relay.to_ooxml_fragments().expect("serialize final");
    assert!(!final_fragments.document_xml.contains("<w:ins"));
    assert!(!final_fragments.document_xml.contains("<w:del"));
    assert_eq!(
        final_fragments
            .document_xml
            .matches("<w:commentRangeStart")
            .count(),
        3
    );
    assert_eq!(
        final_fragments
            .document_xml
            .matches("<w:commentReference")
            .count(),
        5
    );
    for reply_id in [4, 5] {
        assert!(final_fragments
            .document_xml
            .contains(&format!("<w:commentReference w:id=\"{reply_id}\"/>")));
    }
    let parsed_final = ReviewDocument::from_ooxml_fragments(&final_fragments).expect("parse final");
    assert_eq!(parsed_final, relay);

    // Thread resolution/reopen/delete after the relay.
    relay.resolve_comment(4).expect("resolve via reply");
    assert!(relay.comment(1).expect("c1").is_resolved());
    assert!(relay.comment(4).expect("c4").is_resolved());
    assert!(!relay.comment(2).expect("c2").is_resolved());
    assert!(!relay.comment(5).expect("c5").is_resolved());
    relay.reopen_comment(1).expect("reopen root");
    assert!(!relay.comment(1).expect("c1").is_resolved());
    assert!(!relay.comment(4).expect("c4").is_resolved());
    let deleted = relay.delete_comment(1).expect("delete thread 1");
    assert_eq!(deleted, vec![1, 4]);
    assert_eq!(relay.comment_count(), 3);
    assert_eq!(relay.comment_anchor_text(2).expect("c2"), "Effective Date");
    assert_eq!(relay.comment_anchor_text(3).expect("c3"), "45 days");
    let after_delete = relay.to_ooxml_fragments().expect("serialize after delete");
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&after_delete).expect("parse after delete"),
        relay
    );
}

#[test]
fn strict_author_isolation_with_interleaved_edits() {
    let base = "one two three four";
    let mut document = ReviewDocument::from_text(base).expect("document");
    document
        .track_insertion(
            0,
            0,
            "ALICE ",
            attribution(1, "Alice", "2026-12-23T09:00:00Z"),
        )
        .expect("Alice insert");
    let three = char_find(&document.raw_paragraph_text(0).expect("raw"), "three");
    document
        .track_insertion(
            0,
            three,
            "BOB ",
            attribution(2, "Bob", "2026-12-23T09:01:00Z"),
        )
        .expect("Bob insert");
    let two = char_range(&document.raw_paragraph_text(0).expect("raw"), "two");
    document
        .track_deletion(
            0,
            two.0,
            two.1,
            attribution(3, "Alice", "2026-12-23T09:02:00Z"),
        )
        .expect("Alice delete");
    let four = char_range(&document.raw_paragraph_text(0).expect("raw"), "four");
    document
        .track_deletion(
            0,
            four.0,
            four.1,
            attribution(4, "Bob", "2026-12-23T09:03:00Z"),
        )
        .expect("Bob delete");
    let alice = Author::new("Alice").expect("Alice");
    let bob = Author::new("Bob").expect("Bob");
    let bob_span_before = document.revision_span(2).expect("Bob span");
    let bob_delete_span_before = document.revision_span(4).expect("Bob delete span");

    let mut rejected_alice = document.clone();
    let outcome = rejected_alice
        .reject_by_author(&alice)
        .expect("reject Alice");
    assert_eq!(outcome.applied(), &[1, 3]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(rejected_alice.revision_count(), 2);
    assert_eq!(rejected_alice.revision(1), None);
    assert_eq!(rejected_alice.revision(3), None);
    assert_eq!(
        rejected_alice.raw_paragraph_text(0).expect("raw"),
        "one two BOB three four"
    );
    assert_eq!(rejected_alice.accepted_text(), "one two BOB three ");
    // Bob's revision metadata/attribution is unchanged.
    for id in [2, 4] {
        assert_eq!(
            rejected_alice
                .revision(id)
                .expect("Bob revision")
                .author()
                .as_str(),
            "Bob"
        );
    }
    assert_eq!(
        rejected_alice.revision(2).expect("Bob revision").kind(),
        RevisionKind::Insert
    );
    assert_eq!(
        rejected_alice.revision(4).expect("Bob revision").kind(),
        RevisionKind::Delete
    );
    // Bob's insertion still spans the inserted text; Bob's deletion still
    // spans "four" shifted left by Alice's removed insertion.
    assert_eq!(
        rejected_alice
            .revision_span(2)
            .expect("Bob insert span")
            .end
            - rejected_alice
                .revision_span(2)
                .expect("Bob insert span")
                .start,
        4
    );
    let expected_four_start = char_find("one two BOB three four", "four");
    assert_eq!(
        rejected_alice.revision_span(4).expect("Bob delete span"),
        RevisionSpan {
            paragraph: 0,
            start: expected_four_start,
            end: expected_four_start + 4
        }
    );
    assert!(
        rejected_alice
            .revision_span(2)
            .expect("Bob insert span")
            .start
            < bob_span_before.start
    );
    assert!(
        bob_delete_span_before.start > two.0,
        "the original Bob deletion was placed after Alice's text"
    );

    // Accepting Bob's remaining revisions still applies both of Bob's edits.
    let mut accepted_bob = document.clone();
    let outcome = accepted_bob.accept_by_author(&bob).expect("accept Bob");
    assert_eq!(outcome.applied(), &[2, 4]);
    assert_eq!(accepted_bob.revision_count(), 2);
    assert_eq!(
        accepted_bob
            .revision(1)
            .expect("Alice revision")
            .author()
            .as_str(),
        "Alice"
    );
    assert_eq!(
        accepted_bob
            .revision(3)
            .expect("Alice revision")
            .author()
            .as_str(),
        "Alice"
    );
    // Alice's deletion and insertion are still pending in the raw view.
    assert_eq!(
        accepted_bob.raw_paragraph_text(0).expect("raw"),
        "ALICE one two BOB three "
    );
    let fragments = accepted_bob.to_ooxml_fragments().expect("serialize");
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, accepted_bob);
}

#[test]
fn comments_discussion_threads_resolution_delete_and_anchor_stability() {
    let mut document = ReviewDocument::from_paragraphs([
        "First paragraph with terms.",
        "Second paragraph with terms.",
    ])
    .expect("document");
    let first_terms = char_range("First paragraph with terms.", "terms");
    let second_terms = char_range("Second paragraph with terms.", "terms");
    document
        .add_comment(
            attribution(1, "Alice", "2026-12-23T09:00:00Z"),
            "First thread root.\nSecond line of discussion.",
            0,
            first_terms.0,
            first_terms.1,
        )
        .expect("comment 1");
    document
        .add_comment(
            attribution(2, "Alice", "2026-12-23T09:01:00Z"),
            "Second paragraph comment.",
            1,
            second_terms.0,
            second_terms.1,
        )
        .expect("comment 2");
    document
        .reply_to_comment(
            1,
            attribution(3, "Bob", "2026-12-23T10:00:00Z"),
            "Reply by Bob.",
        )
        .expect("reply 3");
    document
        .reply_to_comment(
            3,
            attribution(4, "Alice", "2026-12-23T10:05:00Z"),
            "Follow-up by Alice.",
        )
        .expect("reply 4");
    assert_eq!(
        document
            .replies(1)
            .expect("replies")
            .iter()
            .map(|comment| comment.id())
            .collect::<Vec<_>>(),
        vec![3]
    );
    assert_eq!(
        document
            .replies(3)
            .expect("replies")
            .iter()
            .map(|comment| comment.id())
            .collect::<Vec<_>>(),
        vec![4]
    );
    assert_eq!(
        document
            .thread(4)
            .expect("thread")
            .iter()
            .map(|comment| comment.id())
            .collect::<Vec<_>>(),
        vec![1, 3, 4]
    );
    for id in [1, 3, 4] {
        assert_eq!(document.comment_anchor_text(id).expect("anchor"), "terms");
        assert_eq!(document.comment_anchor(id).expect("anchor").paragraph, 0);
    }
    assert_eq!(document.comment_anchor_text(2).expect("anchor"), "terms");
    assert_eq!(document.comment_anchor(2).expect("anchor").paragraph, 1);
    assert_eq!(
        document.comment(1).expect("c1").body(),
        "First thread root.\nSecond line of discussion."
    );

    // A tracked edit in paragraph 0 before the anchor shifts raw offsets but
    // keeps anchor text stable; a tracked deletion of paragraph 1's anchored
    // terms collapses only that comment's range.
    document
        .track_insertion(
            0,
            0,
            "Draft: ",
            attribution(10, "Bob", "2026-12-23T10:10:00Z"),
        )
        .expect("insert prefix");
    document
        .track_deletion(
            1,
            second_terms.0,
            second_terms.1,
            attribution(11, "Bob", "2026-12-23T10:11:00Z"),
        )
        .expect("delete second terms");
    assert_eq!(document.comment_anchor_text(1).expect("anchor"), "terms");
    assert_eq!(document.comment_anchor_text(3).expect("anchor"), "terms");
    assert_eq!(document.comment_anchor_text(2).expect("anchor"), "terms");
    document.accept_revision(11).expect("accept deletion");
    assert_eq!(document.comment_count(), 4);
    assert_eq!(document.comment_anchor_text(2).expect("collapsed"), "");
    assert_eq!(document.comment_anchor_text(1).expect("intact"), "terms");
    assert_eq!(document.comment_anchor_text(4).expect("intact"), "terms");

    // Resolve/reopen are thread-wide and do not leak to the sibling thread.
    document.resolve_comment(3).expect("resolve thread");
    for id in [1, 3, 4] {
        assert!(document.comment(id).expect("comment").is_resolved());
    }
    assert!(!document.comment(2).expect("comment").is_resolved());
    document.reopen_comment(1).expect("reopen thread");
    for id in [1, 3, 4] {
        assert!(!document.comment(id).expect("comment").is_resolved());
    }
    document.resolve_comment(2).expect("resolve sibling");
    assert!(document.comment(2).expect("comment").is_resolved());
    assert!(!document.comment(1).expect("comment").is_resolved());

    // Deleting a middle reply removes its subtree only; deleting the root
    // removes the whole thread and returns sorted ids.
    let deleted = document.delete_comment(3).expect("delete middle reply");
    assert_eq!(deleted, vec![3, 4]);
    assert_eq!(document.comment_count(), 2);
    assert_eq!(document.comment_anchor_text(1).expect("anchor"), "terms");
    let deleted = document.delete_comment(1).expect("delete root");
    assert_eq!(deleted, vec![1]);
    assert_eq!(document.comment_count(), 1);
    assert_eq!(document.comment_anchor_text(2).expect("anchor"), "");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert_eq!(
        fragments
            .document_xml
            .matches("<w:commentRangeStart")
            .count(),
        1
    );
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert!(parsed.comment(2).expect("comment").is_resolved());
}

#[test]
fn ooxml_fragments_escape_xml_and_roundtrip_nested_revisions_and_multiline_comments() {
    let mut document = ReviewDocument::from_paragraphs([
        "Café & <tag> \"quoted\" 合同 — synthetic",
        "alpha beta gamma",
    ])
    .expect("document");
    document
        .add_comment(
            attribution(1, "A & B <\"'>", "2026-12-23T09:00:00Z"),
            "Line 1 & <not a tag>\nLine 2 \"quoted\"\n",
            0,
            0,
            4,
        )
        .expect("comment");
    document
        .reply_to_comment(
            1,
            attribution(2, "审阅者 & Co", "2026-12-23T09:01:00Z"),
            "Reply <ok> & \"fine\"",
        )
        .expect("reply");
    document.resolve_comment(1).expect("resolve");
    document
        .track_insertion(
            1,
            5,
            " INS ",
            attribution(3, "A & B <\"'>", "2026-12-23T09:02:00Z"),
        )
        .expect("insert");
    let raw1 = document.raw_paragraph_text(1).expect("raw");
    let inserted = char_range(&raw1, " INS ");
    document
        .track_deletion(
            1,
            inserted.0,
            inserted.1,
            attribution(4, "A & B <\"'>", "2026-12-23T09:03:00Z"),
        )
        .expect("delete inserted text");
    document
        .track_deletion(
            1,
            0,
            5,
            attribution(5, "A & B <\"'>", "2026-12-23T09:04:00Z"),
        )
        .expect("delete alpha");

    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert_eq!(
        document.to_ooxml_fragments().expect("serialize again"),
        fragments
    );
    assert!(fragments
        .document_xml
        .starts_with(&format!("<w:body xmlns:w=\"{WML}\">")));
    assert!(fragments.comments_xml.starts_with(&format!(
        "<w:comments xmlns:w=\"{WML}\" xmlns:w14=\"{W14}\">"
    )));
    assert!(fragments.document_xml.contains("Café"));
    assert!(fragments
        .document_xml
        .contains("&amp; &lt;tag&gt; \"quoted\" 合同 — synthetic"));
    assert!(!fragments.document_xml.contains("<tag>"));
    assert!(fragments.document_xml.contains("<w:ins w:id=\"3\""));
    assert!(fragments.document_xml.contains("<w:del w:id=\"4\""));
    assert!(fragments.document_xml.contains("<w:del w:id=\"5\""));
    assert!(fragments
        .document_xml
        .contains("<w:delText xml:space=\"preserve\">"));
    assert!(fragments
        .comments_xml
        .contains("w:author=\"A &amp; B &lt;&quot;&apos;&gt;\""));
    assert!(!fragments.comments_xml.contains("w:parent"));
    assert!(!fragments.comments_xml.contains("w:resolved"));
    assert!(fragments.comments_extended_xml.contains(
        "<w15:commentsEx xmlns:w15=\"http://schemas.microsoft.com/office/word/2012/wordml\">"
    ));
    assert!(fragments
        .comments_extended_xml
        .contains("w15:paraIdParent=\""));
    assert!(fragments.comments_extended_xml.contains("w15:done=\"1\""));
    assert!(fragments
        .comments_xml
        .contains("Line 1 &amp; &lt;not a tag&gt;"));
    assert!(!fragments.comments_xml.contains("<not a tag>"));

    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert_eq!(
        parsed.comment(1).expect("comment").body(),
        "Line 1 & <not a tag>\nLine 2 \"quoted\"\n"
    );
    assert_eq!(
        parsed.comment(2).expect("reply").author().as_str(),
        "审阅者 & Co"
    );
    assert_eq!(parsed.comment(2).expect("reply").parent_id(), Some(1));
    assert!(parsed.comment(1).expect("comment").is_resolved());
    assert!(parsed.comment(2).expect("reply").is_resolved());
    assert_eq!(
        parsed.revision(3).expect("revision").author().as_str(),
        "A & B <\"'>"
    );
    assert_eq!(parsed.comment_anchor_text(1).expect("anchor"), "Café");
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);
}

#[test]
fn strict_malformed_and_missing_reference_rejections() {
    let good_comment = "<w:comment w:id=\"1\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:p><w:r><w:t>note</w:t></w:r></w:p></w:comment>";
    let good_markers = "<w:commentRangeStart w:id=\"1\"/><w:r><w:t>text</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r>";
    let valid = parse_fragments(&format!("<w:p>{good_markers}</w:p>"), good_comment);
    assert!(valid.is_ok());
    let parsed = valid.expect("valid");
    assert_eq!(parsed.comment_anchor_text(1).expect("anchor"), "text");
    assert_eq!(parsed.revision_count(), 0);

    // Malformed XML and wrong roots.
    assert!(matches!(
        parse_fragments("<w:p>", good_comment),
        Err(ReviewError::MalformedXml {
            fragment: "document",
            ..
        })
    ));
    assert!(matches!(
        parse_fragments(&format!("<w:p>{good_markers}</w:p>"), "<w:comments>"),
        Err(ReviewError::MalformedXml {
            fragment: "comments",
            ..
        })
    ));
    assert!(matches!(
        ReviewDocument::from_ooxml(
            &format!("{DOC_OPEN}</w:body>"),
            &format!("<w:notComments xmlns:w=\"{WML}\"/>")
        ),
        Err(ReviewError::MalformedComments(_))
    ));
    assert!(matches!(
        ReviewDocument::from_ooxml(
            &format!("<w:notBody xmlns:w=\"{WML}\"/>"),
            &format!("{COMMENTS_OPEN}</w:comments>")
        ),
        Err(ReviewError::MalformedDocument(_))
    ));

    // Missing/extra comment range markers and references.
    assert!(matches!(
        parse_fragments(
            "<w:p><w:r><w:t>text</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r></w:p>",
            good_comment
        ),
        Err(ReviewError::MissingCommentRangeStart(1))
    ));
    assert!(matches!(
        parse_fragments(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>text</w:t></w:r></w:p>",
            good_comment
        ),
        Err(ReviewError::MissingCommentRangeEnd(1))
    ));
    assert!(matches!(
        parse_fragments(
            "<w:p><w:commentRangeStart w:id=\"1\"/><w:r><w:t>text</w:t></w:r><w:commentRangeEnd w:id=\"1\"/></w:p>",
            good_comment
        ),
        Err(ReviewError::MissingCommentReference(1))
    ));
    assert!(matches!(
        parse_fragments(
            "<w:p><w:commentRangeStart w:id=\"9\"/><w:r><w:t>text</w:t></w:r><w:commentRangeEnd w:id=\"9\"/><w:r><w:commentReference w:id=\"9\"/></w:r></w:p>",
            good_comment
        ),
        Err(ReviewError::UnknownCommentReference(9))
    ));
    assert!(matches!(
        parse_fragments_ext(
            &format!("<w:p>{good_markers}</w:p>"),
            "<w:comment w:id=\"1\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\" w:parent=\"9\"><w:p><w:r><w:t>note</w:t></w:r></w:p></w:comment>",
            ""
        ),
        Err(ReviewError::NonStandardCommentAttribute(ref name)) if name == "w:parent"
    ));

    // Revision fragments: missing metadata, duplicate id, empty wrapper,
    // wrong text element, unknown child/attribute, and malformed XML are
    // rejected instead of silently dropping any revision.
    let revision_cases = [
        (
            "<w:p><w:ins w:id=\"1\" w:author=\"Alice\"><w:r><w:t>x</w:t></w:r></w:ins></w:p>",
            "missing date",
        ),
        (
            "<w:p><w:ins w:id=\"1\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:ins></w:p>",
            "missing author",
        ),
        (
            "<w:p><w:ins w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:ins></w:p>",
            "missing id",
        ),
        (
            "<w:p><w:ins w:id=\"1\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"></w:ins></w:p>",
            "empty revision",
        ),
        (
            "<w:p><w:del w:id=\"1\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:del></w:p>",
            "w:t inside w:del",
        ),
        (
            "<w:p><w:r><w:delText>x</w:delText></w:r></w:p>",
            "w:delText outside w:del",
        ),
        (
            "<w:p><w:ins w:id=\"1\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:ins><w:ins w:id=\"1\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>y</w:t></w:r></w:ins></w:p>",
            "duplicate id",
        ),
        (
            "<w:p><w:ins w:id=\"1\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>x</w:t></w:r><w:move/></w:ins></w:p>",
            "unsupported child",
        ),
        (
            "<w:p><w:ins w:id=\"1\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\" w:extra=\"bad\"><w:r><w:t>x</w:t></w:r></w:ins></w:p>",
            "unknown attribute",
        ),
        (
            "<w:p><w:ins w:id=\"1\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>x</w:t></w:r></w:ins>",
            "unclosed p",
        ),
    ];
    for (document_body, label) in revision_cases {
        let result = parse_fragments(document_body, "");
        assert!(result.is_err(), "case {label} must be rejected");
    }
    // Valid document with comments part containing a duplicate comment id.
    assert!(matches!(
        parse_fragments(
            &format!("<w:p>{good_markers}</w:p>"),
            &format!("{good_comment}{good_comment}")
        ),
        Err(ReviewError::DuplicateCommentId(1))
    ));
    // Reply range markers are rejected, while reply comment references are
    // required at the thread root's range end.
    let reply = "<w:comment w:id=\"2\" w:author=\"Bob\" w:date=\"2026-12-23T09:01:00Z\"><w:p w14:paraId=\"22222222\"><w:r><w:t>reply</w:t></w:r></w:p></w:comment>";
    let root_with_para = "<w:comment w:id=\"1\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:p w14:paraId=\"11111111\"><w:r><w:t>note</w:t></w:r></w:p></w:comment>";
    let reply_ext =
        "<w15:commentEx w15:paraId=\"22222222\" w15:paraIdParent=\"11111111\" w15:done=\"0\"/>";
    assert!(matches!(
        parse_fragments_ext(
            &format!("<w:p>{good_markers}<w:commentRangeStart w:id=\"2\"/><w:commentRangeEnd w:id=\"2\"/></w:p>"),
            &format!("{root_with_para}{reply}"),
            reply_ext
        ),
        Err(ReviewError::UnexpectedCommentMarker(2))
    ));
    parse_fragments_ext(
        &format!("<w:p>{good_markers}<w:r><w:commentReference w:id=\"2\"/></w:r></w:p>"),
        &format!("{root_with_para}{reply}"),
        reply_ext,
    )
    .expect("reply commentReference accepted");
    assert!(matches!(
        parse_fragments_ext(
            &format!("<w:p>{good_markers}</w:p>"),
            &format!("{root_with_para}{reply}"),
            reply_ext
        ),
        Err(ReviewError::MissingCommentReference(2))
    ));
}

#[test]
fn overlapping_revisions_rejected_atomically_and_nested_revisions_roundtrip() {
    let mut document = ReviewDocument::from_text("abcdefgh").expect("document");
    document
        .track_insertion(0, 2, "XYZ", attribution(1, "Alice", "2026-12-23T09:00:00Z"))
        .expect("insert");
    let snapshot = document.clone();
    // Raw text: ab XYZ cdefgh. Rev 1 spans indices 2..5.
    let err = document
        .track_deletion(0, 4, 8, attribution(2, "Bob", "2026-12-23T09:01:00Z"))
        .expect_err("crossing range must be rejected");
    assert_eq!(
        err,
        ReviewError::OverlappingRevisions {
            first: 1,
            second: 2
        }
    );
    assert_eq!(document, snapshot);

    // Cross-author nesting insertion is rejected atomically; same-author
    // nested insertion is accepted and round-trips.
    let mut nested = ReviewDocument::from_text("abcd").expect("nested document");
    nested
        .track_insertion(
            0,
            1,
            "LMN",
            attribution(10, "Alice", "2026-12-23T09:10:00Z"),
        )
        .expect("outer insertion");
    // Raw: a LMN bcd. Inserting at index 2 is between L and M, strictly
    // inside Alice's insertion.
    let before_nested = nested.clone();
    let error = nested
        .track_insertion(0, 2, "!", attribution(11, "Bob", "2026-12-23T09:11:00Z"))
        .expect_err("cross-author nested insertion must fail closed");
    assert_eq!(
        error,
        ReviewError::OverlappingRevisions {
            first: 10,
            second: 11
        }
    );
    assert_eq!(nested, before_nested);
    assert_eq!(nested.revision(11), None);
    nested
        .track_insertion(0, 2, "!", attribution(12, "Alice", "2026-12-23T09:12:00Z"))
        .expect("same-author nested insertion");
    assert_eq!(nested.raw_text(), "aL!MNbcd");
    assert_eq!(nested.accepted_text(), "aL!MNbcd");
    assert_eq!(nested.rejected_text(), "abcd");
    let fragments = nested.to_ooxml_fragments().expect("serialize nested");
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse nested");
    assert_eq!(parsed, nested);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);
}

#[test]
fn relay_cross_author_insertion_inside_deletion_is_rejected_atomically() {
    let base = "The cat sat.";
    let mut document = ReviewDocument::from_text(base).expect("document");
    let alice = Author::new("Alice").expect("Alice");
    let bob = Author::new("Bob").expect("Bob");
    let cat = char_range(base, "cat");
    document
        .track_deletion(
            0,
            cat.0,
            cat.1,
            attribution(1, "Alice", "2026-12-23T09:00:00Z"),
        )
        .expect("Alice deletion");
    let snapshot = document.clone();

    // Bob inserts strictly inside Alice's deleted "cat" (between 'c' and 'a').
    let error = document
        .track_insertion(
            0,
            cat.0 + 1,
            "dog",
            attribution(2, "Bob", "2026-12-23T09:01:00Z"),
        )
        .expect_err("insertion inside another author's deletion must fail closed");
    assert_eq!(
        error,
        ReviewError::OverlappingRevisions {
            first: 1,
            second: 2
        }
    );
    assert_eq!(document, snapshot);
    assert_eq!(document.raw_text(), base);
    assert_eq!(document.revision(2), None);
    assert!(!document.raw_text().contains("dog"));
    assert!(document
        .revisions()
        .all(|revision| revision.author() != &bob));
    assert_eq!(
        document.revision(1).expect("Alice deletion").author(),
        &alice
    );
    assert_eq!(
        document
            .revision(1)
            .expect("Alice deletion")
            .timestamp_utc()
            .as_str(),
        "2026-12-23T09:00:00Z"
    );
    assert_eq!(document.accepted_text(), "The  sat.");
    assert_eq!(document.rejected_text(), base);

    let mut accepted = document.clone();
    let outcome = accepted.accept_revision(1).expect("accept Alice deletion");
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(accepted.raw_text(), "The  sat.");
    assert_eq!(accepted.revision_count(), 0);
    assert!(!accepted.raw_text().contains("dog"));

    let mut rejected = document.clone();
    let outcome = rejected.reject_revision(1).expect("reject Alice deletion");
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(rejected.raw_text(), base);
    assert_eq!(rejected.revision_count(), 0);
    assert!(!rejected.raw_text().contains("dog"));

    let mut accepted_all = document.clone();
    let outcome = accepted_all.accept_all();
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(accepted_all.raw_text(), "The  sat.");
    assert_eq!(accepted_all.revision_count(), 0);
    assert!(!accepted_all.raw_text().contains("dog"));

    let mut rejected_by_alice = document.clone();
    let outcome = rejected_by_alice
        .reject_by_author(&alice)
        .expect("reject Alice");
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(rejected_by_alice.raw_text(), base);
    assert_eq!(rejected_by_alice.revision_count(), 0);
    assert!(!rejected_by_alice.raw_text().contains("dog"));

    // A boundary insertion by Bob stays disjoint, keeps Bob's own attribution
    // and survives rejecting Alice.
    let mut disjoint = document.clone();
    disjoint
        .track_insertion(
            0,
            cat.0,
            "big ",
            attribution(3, "Bob", "2026-12-23T09:02:00Z"),
        )
        .expect("Bob insertion at Alice deletion boundary");
    assert_eq!(disjoint.raw_text(), "The big cat sat.");
    let outcome = disjoint.reject_by_author(&alice).expect("reject Alice");
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(disjoint.raw_text(), "The big cat sat.");
    let bob_revision = disjoint.revision(3).expect("Bob revision");
    assert_eq!(bob_revision.author(), &bob);
    assert_eq!(
        bob_revision.timestamp_utc().as_str(),
        "2026-12-23T09:02:00Z"
    );
    assert_eq!(bob_revision.kind(), RevisionKind::Insert);
    assert_eq!(disjoint.revision_count(), 1);
    assert_eq!(disjoint.accepted_text(), "The big cat sat.");
}

#[test]
fn relay_cross_author_insertion_inside_insertion_is_rejected_atomically() {
    let base = "end";
    let mut document = ReviewDocument::from_text(base).expect("document");
    let alice = Author::new("Alice").expect("Alice");
    let bob = Author::new("Bob").expect("Bob");
    document
        .track_insertion(
            0,
            0,
            "hello",
            attribution(1, "Alice", "2026-12-23T09:00:00Z"),
        )
        .expect("Alice insertion");
    let snapshot = document.clone();

    // Bob inserts strictly inside Alice's inserted "hello" (between 'e' and 'l').
    let error = document
        .track_insertion(0, 2, "XX", attribution(2, "Bob", "2026-12-23T09:01:00Z"))
        .expect_err("insertion inside another author's insertion must fail closed");
    assert_eq!(
        error,
        ReviewError::OverlappingRevisions {
            first: 1,
            second: 2
        }
    );
    assert_eq!(document, snapshot);
    assert_eq!(document.raw_text(), "helloend");
    assert_eq!(document.revision(2), None);
    assert!(!document.raw_text().contains("XX"));
    assert!(document
        .revisions()
        .all(|revision| revision.author() != &bob));
    assert_eq!(
        document.revision(1).expect("Alice insertion").author(),
        &alice
    );
    assert_eq!(
        document
            .revision(1)
            .expect("Alice insertion")
            .timestamp_utc()
            .as_str(),
        "2026-12-23T09:00:00Z"
    );
    assert_eq!(document.accepted_text(), "helloend");
    assert_eq!(document.rejected_text(), base);

    let mut rejected = document.clone();
    let outcome = rejected.reject_revision(1).expect("reject Alice insertion");
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(rejected.raw_text(), base);
    assert_eq!(rejected.revision_count(), 0);
    assert!(!rejected.raw_text().contains("XX"));

    let mut rejected_by_alice = document.clone();
    let outcome = rejected_by_alice
        .reject_by_author(&alice)
        .expect("reject Alice");
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(rejected_by_alice.raw_text(), base);
    assert_eq!(rejected_by_alice.revision_count(), 0);
    assert!(!rejected_by_alice.raw_text().contains("XX"));

    let mut accepted = document.clone();
    let outcome = accepted.accept_revision(1).expect("accept Alice insertion");
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(accepted.raw_text(), "helloend");
    assert_eq!(accepted.revision_count(), 0);
    assert!(!accepted.raw_text().contains("XX"));

    let mut accepted_all = document.clone();
    let outcome = accepted_all.accept_all();
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(accepted_all.raw_text(), "helloend");
    assert_eq!(accepted_all.revision_count(), 0);
    assert!(!accepted_all.raw_text().contains("XX"));

    // Bob inserting at the boundary of Alice's insertion stays disjoint and
    // keeps Bob's own attribution when Alice rejects.
    let mut disjoint = document.clone();
    disjoint
        .track_insertion(0, 5, "!", attribution(3, "Bob", "2026-12-23T09:02:00Z"))
        .expect("Bob insertion at Alice insertion boundary");
    assert_eq!(disjoint.raw_text(), "hello!end");
    let outcome = disjoint.reject_by_author(&alice).expect("reject Alice");
    assert_eq!(outcome.applied(), &[1]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(disjoint.raw_text(), "!end");
    let bob_revision = disjoint.revision(3).expect("Bob revision");
    assert_eq!(bob_revision.author(), &bob);
    assert_eq!(
        bob_revision.timestamp_utc().as_str(),
        "2026-12-23T09:02:00Z"
    );
    assert_eq!(bob_revision.kind(), RevisionKind::Insert);
    assert_eq!(disjoint.revision_count(), 1);
    assert_eq!(disjoint.accepted_text(), "!end");
}

#[test]
fn accept_all_and_reject_all_produce_clean_text_and_keep_all_comments() {
    let mut document = ReviewDocument::from_paragraphs([
        "Original clause with terms.",
        "Second clause with terms.",
    ])
    .expect("document");
    let terms0 = char_range("Original clause with terms.", "terms");
    let terms1 = char_range("Second clause with terms.", "terms");
    document
        .add_comment(
            attribution(1, "Alice", "2026-12-23T09:00:00Z"),
            "Thread one.",
            0,
            terms0.0,
            terms0.1,
        )
        .expect("comment 1");
    document
        .add_comment(
            attribution(2, "Bob", "2026-12-23T09:01:00Z"),
            "Thread two.",
            1,
            terms1.0,
            terms1.1,
        )
        .expect("comment 2");
    document
        .reply_to_comment(
            1,
            attribution(3, "Bob", "2026-12-23T09:02:00Z"),
            "Reply on one.",
        )
        .expect("reply 3");
    document
        .track_insertion(
            0,
            0,
            "New ",
            attribution(10, "Alice", "2026-12-23T09:03:00Z"),
        )
        .expect("insert Alice");
    document
        .track_insertion(
            1,
            0,
            "Revised ",
            attribution(11, "Bob", "2026-12-23T09:04:00Z"),
        )
        .expect("insert Bob");
    let delete_range0 = char_range(&document.raw_paragraph_text(0).expect("raw0"), "Original");
    document
        .track_deletion(
            0,
            delete_range0.0,
            delete_range0.1,
            attribution(12, "Alice", "2026-12-23T09:05:00Z"),
        )
        .expect("delete Alice");
    let delete_range1 = char_range(&document.raw_paragraph_text(1).expect("raw1"), "Second");
    document
        .track_deletion(
            1,
            delete_range1.0,
            delete_range1.1,
            attribution(13, "Bob", "2026-12-23T09:06:00Z"),
        )
        .expect("delete Bob");

    let accepted_preview = document.accepted_text();
    let rejected_preview = document.rejected_text();
    assert_eq!(
        accepted_preview,
        "New  clause with terms.\nRevised  clause with terms."
    );
    assert_eq!(
        rejected_preview,
        "Original clause with terms.\nSecond clause with terms."
    );
    assert_ne!(accepted_preview, rejected_preview);

    let mut accepted = document.clone();
    let outcome = accepted.accept_all();
    assert_eq!(outcome.applied(), &[10, 11, 12, 13]);
    assert_eq!(outcome.cascade_removed(), &[] as &[u32]);
    assert_eq!(accepted.revision_count(), 0);
    assert_eq!(accepted.raw_text(), accepted_preview);
    assert_eq!(accepted.accepted_text(), accepted_preview);
    assert_eq!(accepted.rejected_text(), accepted_preview);
    assert_eq!(accepted.comment_count(), 3);
    assert_eq!(accepted.comment_anchor_text(1).expect("c1"), "terms");
    assert_eq!(accepted.comment_anchor_text(2).expect("c2"), "terms");
    assert_eq!(accepted.comment_anchor_text(3).expect("reply"), "terms");
    let accepted_fragments = accepted.to_ooxml_fragments().expect("serialize accepted");
    assert!(!accepted_fragments.document_xml.contains("<w:ins"));
    assert!(!accepted_fragments.document_xml.contains("<w:del"));
    assert_eq!(
        accepted_fragments
            .document_xml
            .matches("<w:commentRangeStart")
            .count(),
        2
    );
    assert_eq!(
        accepted_fragments
            .document_xml
            .matches("<w:commentReference")
            .count(),
        3
    );
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&accepted_fragments).expect("parse accepted"),
        accepted
    );

    let mut rejected = document.clone();
    let outcome = rejected.reject_all();
    assert_eq!(outcome.applied(), &[10, 11, 12, 13]);
    assert_eq!(rejected.revision_count(), 0);
    assert_eq!(rejected.raw_text(), rejected_preview);
    assert_eq!(rejected.accepted_text(), rejected_preview);
    assert_eq!(rejected.rejected_text(), rejected_preview);
    assert_eq!(rejected.comment_count(), 3);
    assert_eq!(rejected.comment_anchor_text(1).expect("c1"), "terms");
    assert_eq!(rejected.comment_anchor_text(2).expect("c2"), "terms");
    let rejected_fragments = rejected.to_ooxml_fragments().expect("serialize rejected");
    assert!(!rejected_fragments.document_xml.contains("<w:ins"));
    assert!(!rejected_fragments.document_xml.contains("<w:del"));
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&rejected_fragments).expect("parse rejected"),
        rejected
    );
}

#[test]
fn revisions_and_comments_keep_immutable_attribution_across_operations() {
    let mut document = ReviewDocument::from_text("abc").expect("document");
    let comment_attr = attribution(7, "Alice", "2026-12-23T09:00:00Z");
    document
        .add_comment(comment_attr.clone(), "note", 0, 0, 1)
        .expect("comment");
    let revision_attr = attribution(8, "Bob", "2026-12-23T09:01:00Z");
    document
        .track_insertion(0, 1, "X", revision_attr.clone())
        .expect("insert");
    document
        .reply_to_comment(7, attribution(9, "Bob", "2026-12-23T09:02:00Z"), "reply")
        .expect("reply");
    let author_before = document.comment(7).expect("comment").author().clone();
    let timestamp_before = document
        .comment(7)
        .expect("comment")
        .timestamp_utc()
        .clone();
    let revision_author_before = document.revision(8).expect("revision").author().clone();
    let revision_timestamp_before = document
        .revision(8)
        .expect("revision")
        .timestamp_utc()
        .clone();

    assert_eq!(
        document.revision(8).expect("revision").attribution(),
        &revision_attr
    );
    assert_eq!(
        document.revision(8).expect("revision").author(),
        &revision_author_before
    );
    assert_eq!(
        document.revision(8).expect("revision").timestamp_utc(),
        &revision_timestamp_before
    );
    assert!(matches!(
        document.add_comment(
            attribution(7, "Bob", "2026-12-23T09:03:00Z"),
            "duplicate",
            0,
            0,
            1
        ),
        Err(ReviewError::DuplicateCommentId(7))
    ));
    assert!(matches!(
        document.track_insertion(0, 0, "dup", attribution(8, "Bob", "2026-12-23T09:04:00Z")),
        Err(ReviewError::DuplicateRevisionId(8))
    ));

    document.resolve_comment(7).expect("resolve");
    document.reopen_comment(7).expect("reopen");
    document.accept_revision(8).expect("accept");
    document.reopen_comment(7).expect("reopen again");
    assert_eq!(
        document.comment(7).expect("comment").attribution(),
        &comment_attr
    );
    assert_eq!(
        document.comment(7).expect("comment").author(),
        &author_before
    );
    assert_eq!(
        document.comment(7).expect("comment").timestamp_utc(),
        &timestamp_before
    );
    assert_eq!(
        document.comment(7).expect("comment").id(),
        comment_attr.id()
    );
    assert_eq!(document.revision(8), None);
    assert_eq!(document.raw_text(), "aXbc");

    // Invalid author/timestamp input is refused before mutation.
    assert!(matches!(
        Attribution::parse(55, "", "2026-12-23T09:00:00Z"),
        Err(ReviewError::InvalidAuthor(_))
    ));
    assert!(matches!(
        Attribution::parse(55, "Alice", "not-a-timestamp"),
        Err(ReviewError::InvalidTimestamp(_))
    ));
}

#[test]
fn comment_bodies_with_multiple_lines_and_unicode_roundtrip_exactly() {
    let mut document = ReviewDocument::from_text("合同条款").expect("document");
    document
        .add_comment(
            attribution(1, "审阅者一", "2026-12-23T09:00:00Z"),
            "第一行\n\n第三行 & <tag>\n",
            0,
            0,
            2,
        )
        .expect("comment");
    document
        .reply_to_comment(
            1,
            attribution(2, "审阅者二", "2026-12-23T09:01:00Z"),
            "回复",
        )
        .expect("reply");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert_eq!(
        parsed.comment(1).expect("comment").body(),
        "第一行\n\n第三行 & <tag>\n"
    );
    assert_eq!(parsed.comment(2).expect("reply").body(), "回复");
    assert_eq!(parsed.comment_anchor_text(1).expect("anchor"), "合同");
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);
    // JSON-ish/newline handling does not corrupt XML fragments.
    assert!(fragments.comments_xml.contains("第一行"));
    assert!(fragments.comments_xml.contains("&amp; &lt;tag&gt;"));
}

struct Lcg {
    state: u64,
}

impl Lcg {
    fn next(&mut self) -> u64 {
        self.state = self
            .state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.state >> 33
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next() as usize) % bound
        }
    }
}

fn assert_stable_roundtrip(document: &ReviewDocument) {
    let fragments = document.to_ooxml_fragments().expect("serialize");
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(&parsed, document);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);
}

#[test]
fn deterministic_mixed_operation_sequence_keeps_roundtrip_invariants() {
    let mut document = ReviewDocument::from_paragraphs([
        "The Supplier shall deliver the Goods within 30 days.",
        "Payment is due within 45 days of invoice receipt.",
        "Governing law: synthetic jurisdiction.",
    ])
    .expect("document");
    let authors = ["Alice", "Bob", "Carol"];
    let inserted_texts = [
        "A",
        "XYZ",
        " & <tag> ",
        "合同",
        "—",
        "\t",
        "\n",
        "quoted \"text\"",
        "123",
    ];
    let comment_bodies = [
        "Note",
        "Line & <tag>\nSecond line",
        "合同批注",
        "\"quoted\"",
        "  padded  ",
    ];
    let mut rng = Lcg {
        state: 0x5eed_2026_1204,
    };
    let mut next_revision_id: u32 = 1;
    let mut next_comment_id: u32 = 1;

    for step in 0..240 {
        let before = document.clone();
        let operation = rng.below(10);
        let author = authors[rng.below(authors.len())];
        let timestamp = format!("2026-12-23T09:{:02}:{:02}Z", step / 60, step % 60);
        let attribution = attribution(
            if operation == 2 || operation == 3 {
                next_comment_id
            } else {
                next_revision_id
            },
            author,
            &timestamp,
        );
        match operation {
            0 => {
                let paragraph = rng.below(document.paragraph_count().max(1));
                if paragraph < document.paragraph_count() {
                    let raw = document.raw_paragraph_text(paragraph).expect("raw");
                    let char_count = raw.chars().count();
                    let index = rng.below(char_count + 1);
                    let text = inserted_texts[rng.below(inserted_texts.len())];
                    let result = document.track_insertion(paragraph, index, text, attribution);
                    if result.is_ok() {
                        next_revision_id += 1;
                    } else {
                        assert_eq!(document, before);
                    }
                }
            }
            1 => {
                let paragraph = rng.below(document.paragraph_count().max(1));
                if paragraph < document.paragraph_count() {
                    let raw = document.raw_paragraph_text(paragraph).expect("raw");
                    let char_count = raw.chars().count();
                    let start = rng.below(char_count + 1);
                    let end = rng.below(char_count + 1);
                    let result = document.track_deletion(paragraph, start, end, attribution);
                    if result.is_ok() {
                        next_revision_id += 1;
                    } else {
                        assert_eq!(document, before);
                    }
                }
            }
            2 => {
                let paragraph = rng.below(document.paragraph_count().max(1));
                if paragraph < document.paragraph_count() {
                    let raw = document.raw_paragraph_text(paragraph).expect("raw");
                    let char_count = raw.chars().count();
                    let start = rng.below(char_count + 1);
                    let end = rng.below(char_count + 1);
                    let body = comment_bodies[rng.below(comment_bodies.len())];
                    let result = document.add_comment(attribution, body, paragraph, start, end);
                    if result.is_ok() {
                        next_comment_id += 1;
                    } else {
                        assert_eq!(document, before);
                    }
                }
            }
            3 => {
                let live: Vec<u32> = document.comments().map(|comment| comment.id()).collect();
                let parent = if live.is_empty() || rng.below(5) == 0 {
                    999_999
                } else {
                    live[rng.below(live.len())]
                };
                let body = comment_bodies[rng.below(comment_bodies.len())];
                let result = document.reply_to_comment(parent, attribution, body);
                if result.is_ok() {
                    next_comment_id += 1;
                } else {
                    assert_eq!(document, before);
                }
            }
            4 => {
                let live: Vec<u32> = document.comments().map(|comment| comment.id()).collect();
                let id = if live.is_empty() || rng.below(6) == 0 {
                    999_999
                } else {
                    live[rng.below(live.len())]
                };
                let result = if rng.below(2) == 0 {
                    document.resolve_comment(id)
                } else {
                    document.reopen_comment(id)
                };
                if result.is_err() {
                    assert_eq!(document, before);
                }
            }
            5 => {
                let live: Vec<u32> = document.comments().map(|comment| comment.id()).collect();
                let id = if live.is_empty() || rng.below(6) == 0 {
                    999_999
                } else {
                    live[rng.below(live.len())]
                };
                let comments_before = document.comment_count();
                let result = document.delete_comment(id);
                match result {
                    Ok(deleted) => {
                        assert!(!deleted.is_empty());
                        assert!(deleted.windows(2).all(|pair| pair[0] < pair[1]));
                        assert!(document.comment_count() < comments_before);
                    }
                    Err(_) => assert_eq!(document, before),
                }
            }
            6 | 7 => {
                let live: Vec<u32> = document.revisions().map(|revision| revision.id()).collect();
                let id = if live.is_empty() || rng.below(8) == 0 {
                    u32::MAX
                } else {
                    live[rng.below(live.len())]
                };
                let result = if operation == 6 {
                    document.accept_revision(id)
                } else {
                    document.reject_revision(id)
                };
                match result {
                    Ok(outcome) => {
                        assert_eq!(outcome.applied(), &[id]);
                        for cascaded in outcome.cascade_removed() {
                            assert!(before.revision(*cascaded).is_some());
                            assert_ne!(*cascaded, id);
                            assert!(document.revision(*cascaded).is_none());
                        }
                    }
                    Err(_) => assert_eq!(document, before),
                }
            }
            8 => {
                let selected = Author::new(author).expect("author");
                let outcome = if rng.below(2) == 0 {
                    document.accept_by_author(&selected)
                } else {
                    document.reject_by_author(&selected)
                }
                .expect("by-author operation");
                // Every other author's edit survives unless it was nested
                // inside an edit that disappeared, in which case it is
                // reported in cascade_removed.
                for revision in before.revisions() {
                    if revision.author() == &selected {
                        continue;
                    }
                    if document.revision(revision.id()).is_none() {
                        assert!(outcome.cascade_removed().contains(&revision.id()));
                    }
                }
                let applied = outcome.applied();
                assert!(applied.windows(2).all(|pair| pair[0] < pair[1]));
            }
            _ => {
                let accepted_preview = document.accepted_text();
                let rejected_preview = document.rejected_text();
                let comments_before = document.comment_count();
                if rng.below(2) == 0 {
                    let outcome = document.accept_all();
                    assert!(outcome.cascade_removed().is_empty());
                    assert_eq!(document.raw_text(), accepted_preview);
                } else {
                    let outcome = document.reject_all();
                    assert!(outcome.cascade_removed().is_empty());
                    assert_eq!(document.raw_text(), rejected_preview);
                }
                assert_eq!(document.revision_count(), 0);
                assert_eq!(document.comment_count(), comments_before);
                assert_eq!(document.accepted_text(), document.raw_text());
                assert_eq!(document.rejected_text(), document.raw_text());
            }
        }
        assert_stable_roundtrip(&document);
        if step % 15 == 0 {
            let accepted_preview = document.accepted_text();
            let rejected_preview = document.rejected_text();
            let comments_before = document.comment_count();
            let mut accepted = document.clone();
            accepted.accept_all();
            assert_eq!(accepted.raw_text(), accepted_preview);
            assert_eq!(accepted.comment_count(), comments_before);
            assert_stable_roundtrip(&accepted);
            let mut rejected = document.clone();
            rejected.reject_all();
            assert_eq!(rejected.raw_text(), rejected_preview);
            assert_eq!(rejected.comment_count(), comments_before);
            assert_stable_roundtrip(&rejected);
        }
    }
}

#[test]
fn comments_extended_roundtrip_threading_and_nonstandard_rejection() {
    let mut document =
        ReviewDocument::from_paragraphs(["threaded terms", "sibling terms"]).expect("document");
    let (first_start, first_end) = char_range("threaded terms", "terms");
    let (second_start, second_end) = char_range("sibling terms", "terms");
    document
        .add_comment(
            attribution(1, "Alice", "2026-12-23T09:00:00Z"),
            "Root comment\nwith a second line.",
            0,
            first_start,
            first_end,
        )
        .expect("root");
    document
        .reply_to_comment(
            1,
            attribution(2, "Bob", "2026-12-23T09:01:00Z"),
            "Threaded reply.",
        )
        .expect("reply");
    document
        .add_comment(
            attribution(3, "Alice", "2026-12-23T09:02:00Z"),
            "Sibling.",
            1,
            second_start,
            second_end,
        )
        .expect("sibling");
    document.resolve_comment(1).expect("resolve thread");
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert!(!fragments.comments_xml.contains("w:parent"));
    assert!(!fragments.comments_xml.contains("w:resolved"));
    assert_eq!(fragments.comments_xml.matches("w14:paraId=").count(), 3);
    assert!(fragments.comments_xml.contains("xmlns:w14="));
    assert!(fragments
        .comments_extended_xml
        .starts_with(&format!("<w15:commentsEx xmlns:w15=\"{W15}\">")));
    assert_eq!(
        fragments
            .comments_extended_xml
            .matches("<w15:commentEx ")
            .count(),
        3
    );
    assert!(fragments
        .comments_extended_xml
        .contains("w15:paraIdParent="));
    assert!(fragments.comments_extended_xml.contains("w15:done=\"1\""));
    assert!(fragments.comments_extended_xml.contains("w15:done=\"0\""));

    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);
    assert!(parsed.comment(1).expect("root").is_resolved());
    assert!(parsed.comment(2).expect("reply").is_resolved());
    assert!(!parsed.comment(3).expect("sibling").is_resolved());
    assert_eq!(parsed.comment(2).expect("reply").parent_id(), Some(1));
    assert_eq!(parsed.comment(2).expect("reply").author().as_str(), "Bob");
    assert_eq!(
        parsed.comment(2).expect("reply").timestamp_utc().as_str(),
        "2026-12-23T09:01:00Z"
    );

    // Crafted commentsEx with w14:paraId links and w15:done="1".
    let markers = "<w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r>";
    let markers_with_reply = "<w:commentRangeStart w:id=\"1\"/><w:r><w:t>a</w:t></w:r><w:commentRangeEnd w:id=\"1\"/><w:r><w:commentReference w:id=\"1\"/></w:r><w:r><w:commentReference w:id=\"2\"/></w:r>";
    let root = "<w:comment w:id=\"1\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:p w14:paraId=\"0A0B0C0D\"><w:r><w:t>note</w:t></w:r></w:p></w:comment>";
    let reply = "<w:comment w:id=\"2\" w:author=\"Bob\" w:date=\"2026-12-23T09:01:00Z\"><w:p w14:paraId=\"1A1B1C1D\"><w:r><w:t>reply</w:t></w:r></w:p></w:comment>";
    let parsed = parse_fragments_ext(
        &format!("<w:p>{markers_with_reply}</w:p>"),
        &format!("{root}{reply}"),
        "<w15:commentEx w15:paraId=\"0A0B0C0D\" w15:done=\"1\"/><w15:commentEx w15:paraId=\"1A1B1C1D\" w15:paraIdParent=\"0A0B0C0D\" w15:done=\"1\"/>",
    )
    .expect("valid crafted commentsEx");
    assert!(parsed.comment(1).expect("root").is_resolved());
    assert!(parsed.comment(2).expect("reply").is_resolved());
    assert_eq!(parsed.comment(2).expect("reply").parent_id(), Some(1));

    // Non-standard w:parent / w:resolved on w:comment are rejected.
    for attribute in ["w:parent=\"2\"", "w:resolved=\"true\""] {
        let comment = format!(
            "<w:comment w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\" {attribute}><w:p><w:r><w:t>note</w:t></w:r></w:p></w:comment>"
        );
        let error = parse_fragments(&format!("<w:p>{markers}</w:p>"), &comment)
            .expect_err("non-standard comment attribute must fail closed");
        assert!(
            matches!(error, ReviewError::NonStandardCommentAttribute(_)),
            "unexpected error: {error:?}"
        );
    }
    // Duplicate paraId, unknown paraId and dangling parent fail closed.
    assert!(matches!(
        parse_fragments_ext(
            &format!("<w:p>{markers}</w:p>"),
            root,
            "<w15:commentEx w15:paraId=\"0A0B0C0D\" w15:done=\"0\"/><w15:commentEx w15:paraId=\"0a0b0c0d\" w15:done=\"1\"/>"
        ),
        Err(ReviewError::DuplicateCommentParaId(_))
    ));
    assert!(matches!(
        parse_fragments_ext(
            &format!("<w:p>{markers}</w:p>"),
            root,
            "<w15:commentEx w15:paraId=\"7FFFFFFF\" w15:done=\"0\"/>"
        ),
        Err(ReviewError::UnknownCommentParaId(_))
    ));
    assert!(matches!(
        parse_fragments_ext(
            &format!("<w:p>{markers_with_reply}</w:p>"),
            &format!("{root}{reply}"),
            "<w15:commentEx w15:paraId=\"1A1B1C1D\" w15:paraIdParent=\"6E6E6E6E\" w15:done=\"0\"/>"
        ),
        Err(ReviewError::DanglingCommentExParent { .. })
    ));
    assert!(matches!(
        parse_fragments_ext(
            &format!("<w:p>{markers}</w:p>"),
            root,
            "<w15:commentEx w15:paraId=\"0A0B0C0D\" w15:done=\"maybe\"/>"
        ),
        Err(ReviewError::MalformedCommentsExtended(_))
    ));
}

#[test]
fn format_change_roundtrip_accept_reject_and_fail_closed() {
    let mut document =
        ReviewDocument::from_paragraphs(["format this text", "second"]).expect("document");
    document
        .track_run_format_change(
            0,
            0,
            6,
            "<w:b/><w:u w:val=\"single\"/>",
            attribution(10, "Alice", "2026-12-23T09:00:00Z"),
        )
        .expect("run format");
    document
        .track_paragraph_format_change(
            0,
            "<w:jc w:val=\"right\"/>",
            attribution(11, "Bob", "2026-12-23T09:01:00Z"),
        )
        .expect("paragraph format");
    assert_eq!(
        document.revision(10).expect("rev 10").kind(),
        RevisionKind::FormatChange
    );
    assert_eq!(
        document.revision(10).expect("rev 10").format_change_scope(),
        Some(FormatChangeScope::Run)
    );
    assert_eq!(
        document.revision(10).expect("rev 10").author().as_str(),
        "Alice"
    );
    assert_eq!(
        document
            .revision(10)
            .expect("rev 10")
            .timestamp_utc()
            .as_str(),
        "2026-12-23T09:00:00Z"
    );
    assert_eq!(
        document.revision(11).expect("rev 11").format_change_scope(),
        Some(FormatChangeScope::Paragraph)
    );
    assert_eq!(
        document.format_change_target(10).expect("target 10"),
        FormatChangeTarget::Run {
            paragraph: 0,
            start: 0,
            end: 6
        }
    );
    assert_eq!(
        document.format_change_target(11).expect("target 11"),
        FormatChangeTarget::Paragraph { paragraph: 0 }
    );
    let fragments = document.to_ooxml_fragments().expect("serialize");
    assert!(fragments.document_xml.contains(
        "<w:rPr><w:b/><w:u w:val=\"single\"/><w:rPrChange w:id=\"10\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:rPr></w:rPr></w:rPrChange></w:rPr>"
    ));
    assert!(fragments.document_xml.contains(
        "<w:pPr><w:jc w:val=\"right\"/><w:pPrChange w:id=\"11\" w:author=\"Bob\" w:date=\"2026-12-23T09:01:00Z\"><w:pPr></w:pPr></w:pPrChange></w:pPr>"
    ));
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse");
    assert_eq!(parsed, document);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);

    let mut accepted = document.clone();
    accepted.accept_revision(10).expect("accept run format");
    accepted
        .accept_revision(11)
        .expect("accept paragraph format");
    assert_eq!(accepted.revision_count(), 0);
    assert_eq!(
        accepted.run_properties_at(0, 0).expect("kept run format"),
        "<w:b/><w:u w:val=\"single\"/>"
    );
    assert_eq!(
        accepted
            .paragraph_properties(0)
            .expect("kept paragraph format"),
        "<w:jc w:val=\"right\"/>"
    );
    let accepted_fragments = accepted.to_ooxml_fragments().expect("serialize accepted");
    assert!(!accepted_fragments.document_xml.contains("w:rPrChange"));
    assert!(!accepted_fragments.document_xml.contains("w:pPrChange"));
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&accepted_fragments).expect("reparse accepted"),
        accepted
    );

    let mut rejected = document.clone();
    rejected.reject_revision(10).expect("reject run format");
    rejected
        .reject_revision(11)
        .expect("reject paragraph format");
    assert_eq!(rejected.revision_count(), 0);
    assert_eq!(rejected.run_properties_at(0, 0).expect("restored run"), "");
    assert_eq!(
        rejected
            .paragraph_properties(0)
            .expect("restored paragraph"),
        ""
    );
    let rejected_fragments = rejected.to_ooxml_fragments().expect("serialize rejected");
    assert!(!rejected_fragments.document_xml.contains("w:rPrChange"));
    assert!(!rejected_fragments.document_xml.contains("w:pPrChange"));
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&rejected_fragments).expect("reparse rejected"),
        rejected
    );

    // Fail-closed validation for malformed formatting changes.
    let malformed_cases = [
        "<w:p><w:r><w:rPr><w:rPrChange w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:rPr><w:rPrChange w:id=\"2\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:rPr/></w:rPrChange></w:rPr></w:rPrChange></w:rPr><w:t>x</w:t></w:r></w:p>",
        "<w:p><w:r><w:rPr><w:rPrChange w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"/></w:rPr><w:t>x</w:t></w:r></w:p>",
        "<w:p><w:r><w:rPr><w:rPrChange w:id=\"1\" w:author=\"\" w:date=\"2026-12-23T09:00:00Z\"><w:rPr/></w:rPrChange></w:rPr><w:t>x</w:t></w:r></w:p>",
        "<w:p><w:r><w:rPr><w:rPrChange w:id=\"1\" w:author=\"A\" w:date=\"not-a-date\"><w:rPr/></w:rPrChange></w:rPr><w:t>x</w:t></w:r></w:p>",
        "<w:p><w:pPr><w:jc w:val=\"center\"/><w:pPrChange w:id=\"1\" w:author=\"A\" w:date=\"2026-12-23T09:00:00Z\"><w:pPr/></w:pPrChange><w:jc w:val=\"left\"/></w:pPr><w:r><w:t>x</w:t></w:r></w:p>",
    ];
    for body in malformed_cases {
        assert!(
            parse_fragments(body, "").is_err(),
            "malformed format change must be rejected: {body}"
        );
    }
    let mut invalid = ReviewDocument::from_text("abc").expect("doc");
    let before = invalid.clone();
    assert!(matches!(
        invalid.track_run_format_change(
            0,
            0,
            2,
            "<w:b>",
            attribution(1, "Alice", "2026-12-23T09:00:00Z")
        ),
        Err(ReviewError::InvalidFormatting(_))
    ));
    assert_eq!(invalid, before);
    assert!(matches!(
        invalid.track_run_format_change(
            0,
            0,
            2,
            "<w:b/>",
            attribution(1, "Alice", "2026-12-23T09:00:00Z")
        ),
        Ok(())
    ));
    let with_format = invalid.clone();
    assert!(matches!(
        invalid.track_run_format_change(
            0,
            0,
            2,
            "<w:i/>",
            attribution(2, "Bob", "2026-12-23T09:01:00Z")
        ),
        Err(ReviewError::OverlappingRevisions {
            first: 1,
            second: 2
        })
    ));
    assert_eq!(invalid, with_format);
}

#[test]
fn move_revision_roundtrip_accept_reject_and_unpaired_range_rejection() {
    let mut document =
        ReviewDocument::from_paragraphs(["move alpha here", "destination"]).expect("document");
    let (source_start, source_end) = char_range("move alpha here", "alpha");
    document
        .track_move(
            0,
            source_start,
            source_end,
            1,
            11,
            attribution(20, "Alice", "2026-12-23T09:00:00Z"),
        )
        .expect("track move");
    let revision = document.revision(20).expect("move revision");
    assert_eq!(revision.kind(), RevisionKind::Move);
    assert_eq!(revision.author().as_str(), "Alice");
    assert_eq!(revision.timestamp_utc().as_str(), "2026-12-23T09:00:00Z");
    let range = document.move_range(20).expect("move range");
    assert_eq!(range.name, revision.move_name().expect("move name"));
    assert_eq!(
        range.source,
        RevisionSpan {
            paragraph: 0,
            start: source_start,
            end: source_end
        }
    );
    assert_eq!(
        range.destination,
        RevisionSpan {
            paragraph: 1,
            start: 11,
            end: 16
        }
    );
    assert_eq!(range.text, "alpha");
    assert_eq!(document.raw_text(), "move alpha here\ndestinationalpha");
    assert_eq!(document.accepted_text(), "move  here\ndestinationalpha");
    assert_eq!(document.rejected_text(), "move alpha here\ndestination");

    let fragments = document.to_ooxml_fragments().expect("serialize move");
    assert!(fragments.document_xml.contains("<w:moveFromRangeStart "));
    assert!(fragments.document_xml.contains("<w:moveFrom w:id=\"20\""));
    assert!(fragments.document_xml.contains("<w:moveFromRangeEnd "));
    assert!(fragments.document_xml.contains("<w:moveToRangeStart "));
    assert!(fragments.document_xml.contains("<w:moveTo w:id=\""));
    assert!(fragments.document_xml.contains("<w:moveToRangeEnd "));
    assert!(fragments
        .document_xml
        .contains("<w:moveFrom w:id=\"20\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t xml:space=\"preserve\">alpha</w:t></w:r></w:moveFrom>"));
    assert!(!fragments
        .document_xml
        .contains("<w:moveFrom w:id=\"20\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:delText"));
    assert!(fragments
        .document_xml
        .contains("<w:t xml:space=\"preserve\">alpha</w:t>"));
    let parsed = ReviewDocument::from_ooxml_fragments(&fragments).expect("parse move");
    assert_eq!(parsed, document);
    assert_eq!(parsed.to_ooxml_fragments().expect("reserialize"), fragments);

    let mut accepted = document.clone();
    accepted.accept_revision(20).expect("accept move");
    assert_eq!(accepted.revision_count(), 0);
    assert_eq!(accepted.raw_text(), "move  here\ndestinationalpha");
    assert!(!accepted
        .to_ooxml_fragments()
        .expect("serialize accepted")
        .document_xml
        .contains("w:moveFrom"));
    let mut rejected = document.clone();
    rejected.reject_revision(20).expect("reject move");
    assert_eq!(rejected.revision_count(), 0);
    assert_eq!(rejected.raw_text(), "move alpha here\ndestination");
    assert!(!rejected
        .to_ooxml_fragments()
        .expect("serialize rejected")
        .document_xml
        .contains("w:moveTo"));

    // Unpaired ranges, duplicate ids and malformed move markup fail closed.
    let start = "<w:moveFromRangeStart w:id=\"1\" w:name=\"moveA\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"/>";
    let from = "<w:moveFrom w:id=\"2\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>alpha</w:t></w:r></w:moveFrom>";
    let from_end = "<w:moveFromRangeEnd w:id=\"1\"/>";
    let to_start = "<w:moveToRangeStart w:id=\"3\" w:name=\"moveA\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"/>";
    let to = "<w:moveTo w:id=\"4\" w:author=\"Alice\" w:date=\"2026-12-23T09:00:00Z\"><w:r><w:t>alpha</w:t></w:r></w:moveTo>";
    let to_end = "<w:moveToRangeEnd w:id=\"3\"/>";
    let paired = format!("<w:p>{start}{from}{from_end}{to_start}{to}{to_end}</w:p>");
    assert!(ReviewDocument::from_ooxml(
        &format!("{DOC_OPEN}{paired}</w:body>"),
        &format!("{COMMENTS_OPEN}</w:comments>")
    )
    .is_ok());

    let unpaired_cases = [
        format!("<w:p>{start}{from}</w:p>"),
        format!("<w:p>{start}{from}{from_end}</w:p>"),
        format!("<w:p>{from}</w:p>"),
        format!("<w:p>{from_end}</w:p>"),
        format!("<w:p>{start}{from}{from_end}{to_start}{to}</w:p>"),
        format!("<w:p>{to_start}{to}{to_end}</w:p>"),
        format!(
            "<w:p>{start}{from}{from_end}{}{to}{to_end}</w:p>",
            to_start.replace("moveA", "moveB")
        ),
    ];
    for body in unpaired_cases {
        let error = parse_fragments(&body, "").expect_err("unpaired move must fail closed");
        assert!(
            matches!(error, ReviewError::UnpairedMoveRange(_)),
            "expected UnpairedMoveRange, got {error:?}"
        );
    }
    // Duplicate annotation id between moveFrom and moveTo.
    let duplicate = format!(
        "<w:p>{start}{from}{from_end}{to_start}{}{to_end}</w:p>",
        to.replace("w:id=\"4\"", "w:id=\"2\"")
    );
    assert!(matches!(
        parse_fragments(&duplicate, ""),
        Err(ReviewError::DuplicateRevisionId(2))
    ));
    // Duplicate move range start id.
    let duplicate_range = format!(
        "<w:p>{start}{from}{from_end}{}{to}{to_end}</w:p>",
        to_start.replace("id=\"3\"", "id=\"1\"")
    );
    assert!(matches!(
        parse_fragments(&duplicate_range, ""),
        Err(ReviewError::DuplicateMoveRangeId(1))
    ));
    // Source/destination text mismatch.
    let mismatch = format!(
        "<w:p>{start}{from}{from_end}{to_start}{}{to_end}</w:p>",
        to.replace(">alpha<", ">beta<")
    );
    assert!(matches!(
        parse_fragments(&mismatch, ""),
        Err(ReviewError::MoveTextMismatch { id: 2 })
    ));
    // Author/date mismatch.
    let attr_mismatch = format!(
        "<w:p>{start}{from}{from_end}{to_start}{}{to_end}</w:p>",
        to.replace("Alice", "Bob")
    );
    assert!(matches!(
        parse_fragments(&attr_mismatch, ""),
        Err(ReviewError::MoveAttributionMismatch { id: 2 })
    ));
}

#[test]
fn move_accept_relocates_comment_anchor_and_format_run_enforces_bijection() {
    let mut doc = ReviewDocument::from_paragraphs(["alpha beta", "gamma"]).expect("document");
    doc.add_comment(
        attribution(1, "Bob", "2026-12-23T09:00:00Z"),
        "alpha note",
        0,
        0,
        5,
    )
    .expect("comment");
    doc.track_move(
        0,
        0,
        5,
        1,
        5,
        attribution(2, "Alice", "2026-12-23T09:01:00Z"),
    )
    .expect("move alpha");
    doc.accept_revision(2).expect("accept move");
    assert_eq!(doc.raw_text(), " beta\ngammaalpha");
    assert_eq!(
        doc.comment_anchor(1).expect("relocated"),
        CommentAnchor {
            paragraph: 1,
            start: 5,
            end: 10
        }
    );
    assert_eq!(doc.comment_anchor_text(1).expect("text"), "alpha");
    let fragments = doc.to_ooxml_fragments().expect("serialize");
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&fragments).expect("reparse"),
        doc
    );

    // FormatRun cannot span a comment anchor boundary.
    let mut fmt_doc = ReviewDocument::from_text("abcdef").expect("document");
    fmt_doc
        .add_comment(
            attribution(10, "Bob", "2026-12-23T09:02:00Z"),
            "cd note",
            0,
            2,
            4,
        )
        .expect("comment");
    assert!(matches!(
        fmt_doc.track_run_format_change(
            0,
            0,
            6,
            "<w:b/>",
            attribution(11, "Alice", "2026-12-23T09:03:00Z")
        ),
        Err(ReviewError::InvalidFormatting(_))
    ));
}

#[test]
fn accept_all_and_accept_by_author_relocate_move_comment_anchors_and_unaccepted_roundtrip() {
    // Unaccepted move with inner comment markers inside w:moveFrom round-trips.
    let mut doc = ReviewDocument::from_paragraphs(["abXYZcd", "ef gh", "dest"]).expect("document");
    // Paragraph 0: wholly-contained comment on "XYZ" (2..5) + left partial "bX" (1..3).
    doc.add_comment(
        attribution(1, "Bob", "2026-12-23T09:00:00Z"),
        "whole",
        0,
        2,
        5,
    )
    .expect("whole");
    doc.add_comment(
        attribution(2, "Bob", "2026-12-23T09:01:00Z"),
        "left partial",
        0,
        1,
        3,
    )
    .expect("left partial");
    // Outer-boundary collapsed comment on "a" (0..1) collapsed before move.
    doc.add_comment(
        attribution(3, "Bob", "2026-12-23T09:02:00Z"),
        "outer",
        0,
        0,
        1,
    )
    .expect("outer");
    doc.track_deletion(0, 0, 1, attribution(4, "Bob", "2026-12-23T09:03:00Z"))
        .expect("delete a");
    doc.accept_revision(4).expect("collapse outer");
    // Paragraph 0 is now "bXYZcd" (XYZ is 1..4).
    doc.add_comment(
        attribution(5, "Alice", "2026-12-23T09:04:00Z"),
        "inner Y",
        0,
        2,
        3,
    )
    .expect("inner Y");
    // Paragraph 1: wholly-contained comment on "ef" (0..2) for same-paragraph move.
    doc.add_comment(
        attribution(6, "Alice", "2026-12-23T09:05:00Z"),
        "same para",
        1,
        0,
        2,
    )
    .expect("same para");
    doc.track_move(
        0,
        1,
        4,
        2,
        4,
        attribution(10, "Alice", "2026-12-23T09:06:00Z"),
    )
    .expect("cross-para move");
    doc.track_move(
        1,
        0,
        2,
        1,
        5,
        attribution(11, "Bob", "2026-12-23T09:07:00Z"),
    )
    .expect("same-para move");

    let unaccepted_fragments = doc.to_ooxml_fragments().expect("serialize unaccepted");
    let move_from_start = unaccepted_fragments
        .document_xml
        .find("<w:moveFrom w:id=\"10\"")
        .expect("moveFrom 10");
    let move_from_end = unaccepted_fragments.document_xml[move_from_start..]
        .find("</w:moveFrom>")
        .expect("moveFrom end")
        + move_from_start;
    let move_from_xml = &unaccepted_fragments.document_xml[move_from_start..move_from_end];
    assert!(move_from_xml.contains("<w:commentRangeStart w:id=\"5\"/>"));
    assert!(move_from_xml.contains("<w:commentRangeEnd w:id=\"5\"/>"));
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&unaccepted_fragments).expect("reparse unaccepted"),
        doc
    );

    // accept_by_author relocates Alice's cross-para move comments, leaves Bob's alone.
    let mut by_author = doc.clone();
    by_author
        .accept_by_author(&Author::new("Alice").expect("alice"))
        .expect("accept Alice");
    assert_eq!(
        by_author.comment_anchor(1).expect("whole moved"),
        CommentAnchor {
            paragraph: 2,
            start: 4,
            end: 7
        }
    );
    assert_eq!(
        by_author.comment_anchor(5).expect("inner Y moved"),
        CommentAnchor {
            paragraph: 2,
            start: 5,
            end: 6
        }
    );
    assert_eq!(
        by_author.comment_anchor(6).expect("bob move pending"),
        CommentAnchor {
            paragraph: 1,
            start: 0,
            end: 2
        }
    );

    // accept_all relocates both moves' wholly-contained comments and leaves
    // partial overlap and outer-boundary collapsed anchors untouched.
    let mut accepted_all = doc;
    let outcome = accepted_all.accept_all();
    assert_eq!(outcome.applied(), &[10, 11]);
    assert_eq!(accepted_all.raw_text(), "bcd\n ghef\ndestXYZ");
    assert_eq!(
        accepted_all.comment_anchor(1).expect("whole moved"),
        CommentAnchor {
            paragraph: 2,
            start: 4,
            end: 7
        }
    );
    assert_eq!(
        accepted_all.comment_anchor(5).expect("inner Y moved"),
        CommentAnchor {
            paragraph: 2,
            start: 5,
            end: 6
        }
    );
    assert_eq!(
        accepted_all.comment_anchor(6).expect("same para moved"),
        CommentAnchor {
            paragraph: 1,
            start: 3,
            end: 5
        }
    );
    assert_eq!(
        accepted_all.comment_anchor(2).expect("left partial stayed"),
        CommentAnchor {
            paragraph: 0,
            start: 0,
            end: 1
        }
    );
    assert_eq!(
        accepted_all.comment_anchor(3).expect("outer stayed"),
        CommentAnchor {
            paragraph: 0,
            start: 0,
            end: 0
        }
    );
    let accepted_fragments = accepted_all.to_ooxml_fragments().expect("serialize all");
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&accepted_fragments).expect("reparse all"),
        accepted_all
    );
}
