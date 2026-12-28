//! C16 (#1173) offline co-editing through serialized XLSX revisions.

use std::collections::BTreeSet;

use setjoin_spreadsheet::collab::{
    compare, Classification, EditKind, LegacyNote, Message, Revision, ThreadedComment,
    MAX_PAYLOAD_BYTES, MAX_REPLIES, MAX_TEXT_BYTES,
};
use setjoin_spreadsheet::{CellAddr, Error, Result, Workbook};

fn message(author: &str, text: &str) -> Message {
    Message {
        author: author.into(),
        timestamp: "2024-02-29".into(),
        text: text.into(),
    }
}

fn thread() -> ThreadedComment {
    ThreadedComment {
        root: message("Mira", "Check the total"),
        replies: Vec::new(),
        resolved: false,
    }
}

#[test]
fn reply_and_note_deletion_conflict_only_on_the_same_sheet_and_cell() -> Result<()> {
    let at = CellAddr::from_a1("D7")?;
    let adjacent = CellAddr::from_a1("D8")?;
    let mut book = Workbook::with_sheet_name("Review")?;
    let archive = book.add_sheet("Archive")?;
    let note = LegacyNote {
        body: message("Sam", "Provisional"),
    };
    book.set_threaded_comment(0, at, Some(thread()))?;
    for (sheet, cell) in [(0, at), (0, adjacent), (archive, at)] {
        book.set_legacy_note(sheet, cell, Some(note.clone()))?;
    }
    let base = book.to_bytes()?;

    let mut reviewer = Workbook::from_bytes(&base)?;
    let mut replied = reviewer.sheets()[0].threaded_comments()[&at].clone();
    replied.replies.push(message("Jo", "Checked <Q1> & Q2"));
    reviewer.set_threaded_comment(0, at, Some(replied.clone()))?;
    let review_bytes = reviewer.to_bytes()?;
    let left = Revision::new("Jo", &base, &review_bytes)?;

    let mut editor = Workbook::from_bytes(&base)?;
    editor.set_legacy_note(archive, at, None)?;
    editor.set_legacy_note(0, adjacent, None)?;
    let unrelated = Revision::new("Sam", &base, &editor.to_bytes()?)?;
    let separate = compare(&base, &left, &unrelated)?;
    assert_eq!(separate.classification(), Classification::Disjoint);
    assert!(separate.conflicts().is_empty());
    assert_eq!(separate.conflict_notice(), None);

    editor.set_legacy_note(0, at, None)?;
    let edit_bytes = editor.to_bytes()?;
    let right = Revision::new("Sam", &base, &edit_bytes)?;
    let result = compare(&base, &left, &right)?;
    assert_eq!(result.classification(), Classification::Conflict);
    assert_eq!(result.conflicts().len(), 1);
    let pair = &result.conflicts()[0];
    assert_eq!(pair.left.kind, EditKind::Thread);
    assert_eq!(pair.right.kind, EditKind::Note);
    for edit in [&pair.left, &pair.right] {
        assert_eq!(edit.target.sheet.as_ref(), "Review");
        assert_eq!((edit.target.start, edit.target.end), (at, at));
        assert_eq!(edit.affected, edit.target);
    }
    let notice = result.conflict_notice().expect("one reported conflict");
    for detail in ["Jo", "Sam", "Thread 'Review'!D7", "Note 'Review'!D7"] {
        assert!(notice.contains(detail), "{notice}");
    }

    let [review, edit] = result.versions();
    assert_eq!((review.author(), edit.author()), ("Jo", "Sam"));
    assert!(review.verify_original(&review_bytes));
    assert!(edit.verify_original(&edit_bytes));
    let review = Workbook::from_bytes(review.bytes())?;
    let edit = Workbook::from_bytes(edit.bytes())?;
    assert_eq!(review.sheets()[0].threaded_comments()[&at], replied);
    assert_eq!(review.sheets()[0].legacy_notes()[&at], note);
    assert_eq!(edit.sheets()[0].threaded_comments()[&at], thread());
    assert!(edit.sheets()[0].legacy_notes().is_empty());
    Ok(())
}

#[test]
fn final_reply_survives_a_rejected_replacement_and_stale_parent() -> Result<()> {
    let at = CellAddr::from_a1("B2")?;
    let mut book = Workbook::new();
    let original = book.to_bytes()?;
    book.set_threaded_comment(0, at, Some(thread()))?;
    let base = book.to_bytes()?;
    let mut full = thread();
    for index in 1..=MAX_REPLIES {
        full.replies.push(message("Jo", &format!("Review {index}")));
    }
    book.set_threaded_comment(0, at, Some(full.clone()))?;
    let accepted = book.to_bytes()?;
    let mut overflow = full.clone();
    overflow.resolved = true;
    overflow.replies.push(message("Sam", "Close"));
    assert!(matches!(
        book.set_threaded_comment(0, at, Some(overflow)),
        Err(Error::LimitExceeded(reason)) if reason == "collaboration reply count"
    ));
    assert_eq!(book.to_bytes()?, accepted);

    let replies = Revision::new("Jo", &base, &accepted)?;
    let mut removal = Workbook::from_bytes(&base)?;
    removal.set_threaded_comment(0, at, None)?;
    let removed = removal.to_bytes()?;
    let stale = Revision::new("Sam", &original, &removed)?;
    assert!(matches!(
        compare(&base, &replies, &stale),
        Err(Error::Invalid(_))
    ));
    let same_author = Revision::new("Jo", &base, &removed)?;
    assert!(matches!(
        compare(&base, &replies, &same_author),
        Err(Error::Invalid(_))
    ));
    let current = Revision::new("Sam", &base, &removed)?;
    let result = compare(&base, &replies, &current)?;
    assert_eq!(result.classification(), Classification::Conflict);
    assert_eq!(result.conflicts().len(), 1);
    let preserved = Workbook::from_bytes(result.versions()[0].bytes())?;
    assert_eq!(preserved.sheets()[0].threaded_comments()[&at], full);
    Ok(())
}

#[test]
fn thread_and_note_share_the_exact_worksheet_byte_budget() -> Result<()> {
    let at = CellAddr::from_a1("C3")?;
    let mut book = Workbook::new();
    let other = book.add_sheet("Other")?;
    // Charge exactly 16 KiB per message including the author and calendar day.
    let mut body = message("Jo", "");
    let text_bytes = MAX_TEXT_BYTES - body.author.len() - body.timestamp.len();
    body.text = "é".repeat(text_bytes / 2);
    let discussion = ThreadedComment {
        root: body.clone(),
        replies: vec![body.clone(); MAX_PAYLOAD_BYTES / MAX_TEXT_BYTES - 2],
        resolved: true,
    };
    book.set_threaded_comment(0, at, Some(discussion.clone()))?;
    let note = LegacyNote { body };
    book.set_legacy_note(0, at, Some(note.clone()))?;
    let mut longer = note.clone();
    longer.body.text.push('!');
    assert!(matches!(
        book.set_legacy_note(0, at, Some(longer.clone())),
        Err(Error::LimitExceeded(reason)) if reason == "collaboration worksheet messages or bytes"
    ));
    book.set_legacy_note(other, at, Some(longer.clone()))?;
    let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(reopened.sheets()[0].threaded_comments()[&at], discussion);
    assert_eq!(reopened.sheets()[0].legacy_notes()[&at], note);
    assert_eq!(reopened.sheets()[other].legacy_notes()[&at], longer);
    Ok(())
}

#[test]
fn comparison_reports_8192_formula_comment_pairs_and_rejects_8193() -> Result<()> {
    let base = Workbook::new().to_bytes()?;
    let mut formulas = Workbook::from_bytes(&base)?;
    let mut comments = Workbook::from_bytes(&base)?;
    for row in 1..=64 {
        formulas.set_formula(0, CellAddr::new(row, 2)?, "SUM(A1:A128)")?;
    }
    for row in 1..=128 {
        comments.set_threaded_comment(0, CellAddr::new(row, 1)?, Some(thread()))?;
    }
    let left = Revision::new("Jo", &base, &formulas.to_bytes()?)?;
    let right = Revision::new("Mira", &base, &comments.to_bytes()?)?;
    let result = compare(&base, &left, &right)?;
    assert_eq!(result.classification(), Classification::Conflict);
    assert_eq!(result.conflicts().len(), 8192);
    let mut pairs = BTreeSet::new();
    let start = CellAddr::from_a1("A1")?;
    let end = CellAddr::from_a1("A128")?;
    for pair in result.conflicts() {
        assert_eq!(pair.left.kind, EditKind::Formula);
        assert_eq!(pair.left.affected.start, start);
        assert_eq!(pair.left.affected.end, end);
        assert_eq!(pair.right.kind, EditKind::Thread);
        assert_eq!(pair.right.affected, pair.right.target);
        assert!(pairs.insert((pair.left.target.start, pair.right.target.start)));
    }
    for formula in 1..=64 {
        for comment in 1..=128 {
            assert!(pairs.contains(&(CellAddr::new(formula, 2)?, CellAddr::new(comment, 1)?)));
        }
    }

    // B64 overlaps one formula target and none of the shared input ranges.
    comments.set_threaded_comment(0, CellAddr::from_a1("B64")?, Some(thread()))?;
    let extra = comments.to_bytes()?;
    let overflow = Revision::new("Mira", &base, &extra)?;
    assert!(matches!(
        compare(&base, &left, &overflow),
        Err(Error::LimitExceeded(reason)) if reason == "collaboration conflict pairs"
    ));
    assert!(overflow.verify_original(&extra));
    Ok(())
}
