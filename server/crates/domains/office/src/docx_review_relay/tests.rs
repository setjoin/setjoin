use super::*;
use setjoin_contracts::ids::{Generation, MailboxId, NodeId, SpaceId};
use setjoin_office_docx::review::RevisionKind;

const FIRST: &str = "2024-02-29T10:00:00.120Z";
const SECOND: &str = "2024-02-29T10:03:00Z";

fn access(id: i64) -> Access {
    Access {
        scope: Scope {
            tenant_id: 9,
            document: DocumentId {
                account_id: MailboxId::new(10).expect("account"),
                space_id: SpaceId::new(11).expect("space"),
                node_id: NodeId::new(12).expect("node"),
                epoch: Generation(13),
            },
        },
        actor: ActorId::new(id).expect("reviewer"),
        can_review: true,
    }
}

fn open(paragraphs: &[&str]) -> Result<ReviewRelay, Error> {
    let (a, b) = (access(1), access(2));
    ReviewRelay::new(a.scope, [(a.actor, "Lin"), (b.actor, "Sam")], paragraphs)
}

fn act(relay: &mut ReviewRelay, who: Access, action: Action<'_>) -> Result<Receipt, Error> {
    let base = relay.read(who)?.base;
    let time = if who.actor == access(1).actor {
        FIRST
    } else {
        SECOND
    };
    relay.apply(who, base, time, action)
}

fn span(paragraph: usize, start: usize, end: usize) -> RevisionSpan {
    RevisionSpan {
        paragraph,
        start,
        end,
    }
}

fn anchor(paragraph: usize, start: usize, end: usize) -> CommentAnchor {
    CommentAnchor {
        paragraph,
        start,
        end,
    }
}

fn insert(offset: usize, text: &str) -> Action<'_> {
    Action::Insert {
        paragraph: 0,
        offset,
        text,
    }
}

fn choose(author: Access, selection: Selection, decision: Decision) -> Action<'static> {
    Action::Decide {
        author: author.actor,
        selection,
        decision,
    }
}

#[test]
fn relay_keeps_move_discussion_and_adjacent_thread_distinct() -> Result<(), Error> {
    let (a, b) = (access(1), access(2));
    let mut relay = open(&["甲🙂乙", "xy"])?;
    let note = Action::Comment {
        anchor: anchor(0, 1, 2),
        body: "move?",
    };
    let root = act(&mut relay, a, note)?.operation.id();
    let adjacent = Action::Comment {
        anchor: anchor(1, 0, 1),
        body: "keep",
    };
    let sibling = act(&mut relay, a, adjacent)?.operation.id();
    let movement = Action::Move {
        source: span(0, 1, 2),
        paragraph: 1,
        offset: 0,
    };
    let moved = act(&mut relay, a, movement)?.operation;
    let added = act(&mut relay, a, insert(3, "!"))?.operation;
    act(&mut relay, a, Action::HandOff)?;
    let reply = act(&mut relay, b, Action::Reply { root, body: "yes" })?.operation;
    act(&mut relay, b, Action::Resolve(root))?;
    let deleted = act(&mut relay, b, Action::Delete(span(0, 0, 1)))?.operation;
    let bold = Action::FormatRun {
        span: span(1, 1, 2),
        properties_xml: "<w:b/>",
    };
    let formatted = act(&mut relay, b, bold)?.operation;

    let doc = relay.read(b)?.document;
    assert_eq!(doc.raw_text(), "甲🙂乙!\n🙂xy");
    let pair = doc.move_range(moved.id())?;
    assert_eq!(pair.source, span(0, 1, 2));
    assert_eq!(pair.destination, span(1, 0, 1));
    assert_eq!(pair.text, "🙂");
    assert_eq!(doc.revision_span(added.id())?, span(0, 3, 4));
    assert_eq!(doc.revision_span(deleted.id())?, span(0, 0, 1));
    assert_eq!(doc.revision_span(formatted.id())?, span(1, 1, 2));
    let observed: Vec<_> = doc
        .revisions()
        .map(|r| {
            (
                r.id(),
                r.kind(),
                r.author().as_str(),
                r.timestamp_utc().as_str(),
            )
        })
        .collect();
    assert_eq!(
        observed,
        [
            (3, RevisionKind::Move, "Lin", FIRST),
            (4, RevisionKind::Insert, "Lin", FIRST),
            (8, RevisionKind::Delete, "Sam", SECOND),
            (9, RevisionKind::FormatChange, "Sam", SECOND),
        ]
    );
    let accept = choose(a, Selection::One(moved.id()), Decision::Accept);
    assert_eq!(act(&mut relay, b, accept)?.decided.applied(), &[3]);
    let doc = relay.read(b)?.document;
    assert_eq!(doc.revision_span(added.id())?, span(0, 2, 3));
    assert_eq!(doc.comment_anchor(root)?, anchor(1, 0, 1));
    assert_eq!(doc.comment_anchor_text(reply.id())?, "🙂");
    let response = doc.comment(reply.id()).ok_or(Error::InvalidThread)?;
    assert_eq!(response.parent_id(), Some(root));
    assert_eq!(response.attribution(), &reply);
    assert_eq!(response.body(), "yes");
    assert!(doc.thread(root)?.iter().all(|c| c.is_resolved()));
    assert_eq!(doc.comment_anchor(sibling)?, anchor(1, 1, 2));
    assert_eq!(doc.comment_anchor_text(sibling)?, "x");
    assert!(doc.comment(sibling).is_some_and(|c| !c.is_resolved()));
    let before = doc.clone();
    let base = relay.read(b)?.base;
    for action in [
        Action::Resolve(root),
        Action::Reopen(reply.id()),
        Action::Reply { root, body: "late" },
        Action::Reply {
            root: deleted.id(),
            body: "revision only",
        },
        Action::Resolve(deleted.id()),
        Action::Reopen(deleted.id()),
    ] {
        assert_eq!(act(&mut relay, b, action), Err(Error::InvalidThread));
        let view = relay.read(b)?;
        assert_eq!(view.document, &before);
        assert_eq!(view.base, base);
    }
    act(&mut relay, b, Action::Reopen(root))?;
    let reject = choose(a, Selection::One(added.id()), Decision::Reject);
    act(&mut relay, b, reject)?;
    let doc = relay.read(b)?.document;
    assert_eq!(doc.revision_count(), 2);
    assert_eq!(
        doc.revision(deleted.id()).map(|r| r.attribution()),
        Some(&deleted)
    );
    assert_eq!(
        doc.revision(formatted.id()).map(|r| r.attribution()),
        Some(&formatted)
    );
    let accept = choose(b, Selection::AllByAuthor, Decision::Accept);
    assert_eq!(act(&mut relay, b, accept)?.decided.applied(), &[8, 9]);
    let doc = relay.read(b)?.document;
    assert_eq!(doc.raw_text(), "乙\n🙂xy");
    assert_eq!(doc.run_properties_at(1, 1)?, "<w:b/>");
    assert!(doc.thread(root)?.iter().all(|c| !c.is_resolved()));
    assert_eq!(doc.comment_anchor_text(reply.id())?, "🙂");
    Ok(())
}

#[test]
fn bulk_is_author_scoped_and_collapsed_anchors_survive() -> Result<(), Error> {
    let (a, b) = (access(1), access(2));
    for decision in [Decision::Accept, Decision::Reject] {
        let mut relay = open(&["abc"])?;
        act(&mut relay, a, insert(1, "新"))?;
        act(&mut relay, a, Action::Delete(span(0, 2, 3)))?;
        act(&mut relay, a, Action::HandOff)?;
        let comment = Action::Comment {
            anchor: anchor(0, 1, 2),
            body: "why?",
        };
        let root = act(&mut relay, b, comment)?.operation.id();
        let other = act(&mut relay, b, insert(4, "Z"))?.operation;
        let format = Action::FormatParagraph {
            paragraph: 0,
            properties_xml: r#"<w:jc w:val="right"/>"#,
        };
        act(&mut relay, b, format)?;
        let all = choose(a, Selection::AllByAuthor, decision);
        assert_eq!(act(&mut relay, b, all)?.decided.applied(), &[1, 2]);
        let doc = relay.read(b)?.document;
        assert_eq!(doc.revision_count(), 2);
        assert_eq!(
            doc.revision(other.id()).map(|r| r.attribution()),
            Some(&other)
        );
        assert_eq!(doc.revision_span(other.id())?, span(0, 3, 4));
        assert_eq!(doc.paragraph_properties(0)?, r#"<w:jc w:val="right"/>"#);
        let (expected, range) = match decision {
            Decision::Accept => ("a新c", anchor(0, 1, 2)),
            Decision::Reject => ("abc", anchor(0, 1, 1)),
        };
        assert_eq!(doc.comment_anchor(root)?, range);
        let reject = choose(b, Selection::AllByAuthor, Decision::Reject);
        assert_eq!(act(&mut relay, b, reject)?.decided.applied(), &[5, 6]);
        let doc = relay.read(a)?.document;
        assert_eq!(doc.raw_text(), expected);
        assert_eq!(doc.paragraph_properties(0)?, "");
        assert_eq!(doc.comment_anchor(root)?, range);
        assert_eq!(doc.revision_count(), 0);
    }
    Ok(())
}

#[test]
fn rejected_move_keeps_the_source_thread_and_other_authors_edit() -> Result<(), Error> {
    let (a, b) = (access(1), access(2));
    let mut relay = open(&["one", "two"])?;
    let note = Action::Comment {
        anchor: anchor(0, 0, 3),
        body: "here",
    };
    let root = act(&mut relay, a, note)?.operation.id();
    let movement = Action::Move {
        source: span(0, 0, 3),
        paragraph: 1,
        offset: 0,
    };
    let moved = act(&mut relay, a, movement)?.operation.id();
    act(&mut relay, a, Action::HandOff)?;
    let format = Action::FormatRun {
        span: span(1, 3, 6),
        properties_xml: "<w:i/>",
    };
    let other = act(&mut relay, b, format)?.operation.id();
    let reject = choose(a, Selection::One(moved), Decision::Reject);
    act(&mut relay, b, reject)?;
    let doc = relay.read(b)?.document;
    assert_eq!(doc.raw_text(), "one\ntwo");
    assert_eq!(doc.comment_anchor(root)?, anchor(0, 0, 3));
    assert_eq!(doc.comment_anchor_text(root)?, "one");
    assert_eq!(doc.revision_span(other)?, span(1, 0, 3));
    assert_eq!(doc.run_properties_at(1, 0)?, "<w:i/>");
    let undo = choose(b, Selection::One(other), Decision::Reject);
    act(&mut relay, b, undo)?;
    assert_eq!(relay.read(b)?.document.run_properties_at(1, 0)?, "");
    Ok(())
}

#[test]
fn no_cross_author_overlap_wrong_selection_or_implicit_cascade() -> Result<(), Error> {
    let (a, b) = (access(1), access(2));
    let mut relay = open(&["a"])?;
    act(&mut relay, a, insert(1, "bc"))?;
    act(&mut relay, a, Action::Delete(span(0, 1, 2)))?;
    act(&mut relay, a, Action::HandOff)?;
    let before = relay.read(b)?.document.clone();
    let base = relay.read(b)?.base;
    let one = Selection::One(1);
    for selection in [one, Selection::One(99), Selection::AllByAuthor] {
        let wrong = choose(b, selection, Decision::Accept);
        assert_eq!(act(&mut relay, b, wrong), Err(Error::InvalidSelection));
    }
    let outer = choose(a, one, Decision::Reject);
    assert_eq!(act(&mut relay, b, outer), Err(Error::Cascade));
    for action in [insert(2, "X"), Action::Delete(span(0, 1, 3))] {
        assert!(matches!(
            act(&mut relay, b, action),
            Err(Error::Review(ReviewError::OverlappingRevisions { .. }))
        ));
    }
    assert_eq!(relay.read(b)?.document, &before);
    assert_eq!(relay.read(b)?.base, base);
    let explicit = choose(a, Selection::AllByAuthor, Decision::Reject);
    assert_eq!(act(&mut relay, b, explicit)?.decided.applied(), &[1, 2]);
    assert_eq!(relay.read(b)?.document.raw_text(), "a");
    assert_eq!(act(&mut relay, b, insert(0, "b"))?.operation.id(), 5);
    Ok(())
}

#[test]
fn scope_turn_and_base_are_rechecked_before_mutation() -> Result<(), Error> {
    let (a, b) = (access(1), access(2));
    let mut relay = open(&["a"])?;
    let base = relay.read(a)?.base;
    let mut foreign = a;
    foreign.scope.tenant_id = 10;
    let mut stale = a;
    stale.scope.document.epoch = Generation(14);
    for wrong in [foreign, stale] {
        assert!(matches!(relay.read(wrong), Err(Error::WrongScope)));
        assert_eq!(
            relay.apply(wrong, base, FIRST, Action::HandOff),
            Err(Error::WrongScope)
        );
    }
    for denied in [
        access(3),
        Access {
            can_review: false,
            ..a
        },
    ] {
        assert_eq!(
            relay.apply(denied, base, FIRST, Action::HandOff),
            Err(Error::Denied)
        );
    }
    let early = relay.read(b)?.base;
    assert_eq!(act(&mut relay, b, insert(0, "b")), Err(Error::OutOfTurn));
    assert_eq!(
        relay.apply(a, early, FIRST, Action::HandOff),
        Err(Error::StaleBase)
    );
    relay.apply(a, base, FIRST, Action::HandOff)?;
    assert_eq!(
        relay.apply(b, early, SECOND, insert(0, "b")),
        Err(Error::StaleBase)
    );
    act(&mut relay, b, Action::HandOff)?;
    assert_eq!(
        relay.apply(a, base, FIRST, insert(0, "a")),
        Err(Error::StaleBase)
    );
    assert_eq!(relay.read(a)?.document.raw_text(), "a");
    Ok(())
}

#[test]
fn full_collections_allow_decisions_and_thread_resolution() -> Result<(), Error> {
    let a = access(1);
    let mut relay = open(&["a"])?;
    for _ in 0..MAX_REVISIONS {
        act(&mut relay, a, insert(0, "x"))?;
    }
    assert_eq!(act(&mut relay, a, insert(0, "x")), Err(Error::Limit));
    let note = Action::Comment {
        anchor: anchor(0, 0, 1),
        body: "note",
    };
    let root = act(&mut relay, a, note)?.operation.id();
    for _ in 1..MAX_COMMENTS {
        act(&mut relay, a, Action::Reply { root, body: "ok" })?;
    }
    let extra = Action::Reply {
        root,
        body: "extra",
    };
    assert_eq!(act(&mut relay, a, extra), Err(Error::Limit));
    act(&mut relay, a, Action::Resolve(root))?;
    let accept = choose(a, Selection::AllByAuthor, Decision::Accept);
    assert_eq!(
        act(&mut relay, a, accept)?.decided.applied().len(),
        MAX_REVISIONS
    );
    act(&mut relay, a, insert(0, "b"))?;
    let doc = relay.read(a)?.document;
    assert_eq!(doc.revision_count(), 1);
    assert_eq!(doc.thread(root)?.len(), MAX_COMMENTS);
    assert_eq!(doc.comment_anchor(root)?, anchor(0, 1, 2));
    Ok(())
}

#[test]
fn malformed_or_oversized_input_never_consumes_an_id() -> Result<(), Error> {
    let (a, b) = (access(1), access(2));
    for roster in [
        [(a.actor, "A"), (a.actor, "B")],
        [(a.actor, "A"), (b.actor, "A")],
    ] {
        assert!(matches!(
            ReviewRelay::new(a.scope, roster, &["a"]),
            Err(Error::InvalidRoster)
        ));
    }
    assert!(matches!(open(&[""; MAX_PARAGRAPHS + 1]), Err(Error::Limit)));
    let full = "a".repeat(MAX_BODY_BYTES);
    assert!(matches!(open(&[&full, ""]), Err(Error::Limit)));
    let mut relay = open(&[&full])?;
    let base = relay.read(a)?.base;
    assert!(matches!(
        relay.apply(a, base, "2023-02-29T00:00:00Z", Action::HandOff),
        Err(Error::Review(ReviewError::InvalidTimestamp(_)))
    ));
    let movement = Action::Move {
        source: span(0, 0, 1),
        paragraph: 0,
        offset: 2,
    };
    let comment = Action::Comment {
        anchor: anchor(0, 0, 1),
        body: &full,
    };
    let format = Action::FormatRun {
        span: span(0, 0, 1),
        properties_xml: &full,
    };
    for action in [insert(0, "a"), movement, comment, format] {
        assert_eq!(act(&mut relay, a, action), Err(Error::Limit));
    }
    assert!(act(&mut relay, a, Action::Delete(span(0, 0, usize::MAX))).is_err());
    assert_eq!(relay.read(a)?.base, base);
    assert_eq!(relay.read(a)?.document.raw_text(), full);
    assert_eq!(act(&mut relay, a, Action::HandOff)?.operation.id(), 1);
    Ok(())
}
