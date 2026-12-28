//! E13 (#1038) exercises the in-memory capture ledger with synthetic source grants.

use setjoin_contracts::ids::{ActorId, OperationId};
use setjoin_notes::canonical::{NotesError, LINK_MAX, SEARCH_TEXT_BYTES_MAX, TEXT_NODE_MAX};
use setjoin_notes::capture::{
    preview, Access, Caller, CaptureError, CaptureLedger, Connection, CreateGrant, Destination, Id,
    Input, LedgerScope, Location, Outcome, Preview, Reference, ResolvedLink, Scope, View,
    WebSelection, MAX_RECEIPTS,
};
use setjoin_notes::quick_capture_parser::{normalize_quick_capture, QuickCapture, Visibility};
use setjoin_notes::web_clip_sanitizer::{sanitize_web_clip, ImagePolicy};

const ID: Id = Id::MIN;
const SCOPE: LedgerScope = LedgerScope {
    tenant: ID,
    ledger: ID,
};
const SECTION: Destination = Destination::Section(ID);
const LIST: Destination = Destination::TaskList(ID);
const OP: OperationId = OperationId([1; 16]);
const URL: &str = "https://example.test/articles/";

struct Sources<'a> {
    url: &'a str,
    text: &'a str,
    link: Option<Reference>,
    editor: bool,
}

fn sources(text: &str) -> Sources<'_> {
    Sources {
        url: URL,
        text,
        link: Some(Reference::Task(ID)),
        editor: true,
    }
}

impl Access for Sources<'_> {
    fn caller(&self) -> Caller {
        Caller {
            scope: SCOPE,
            actor: ActorId::new(7).unwrap(),
        }
    }

    fn create_grant(&self, destination: Destination) -> Option<CreateGrant> {
        (destination == SECTION || destination == LIST).then_some(CreateGrant {
            caller: self.caller(),
            destination,
            generation: ID,
        })
    }

    fn can_read(&self, location: Location) -> bool {
        location.destination == SECTION || location.destination == LIST
    }

    fn can_edit(&self, location: Location) -> bool {
        self.editor && self.can_read(location)
    }

    fn web_selection(&self, selection: Id) -> Option<WebSelection<'_>> {
        (selection == ID).then_some(WebSelection {
            caller: self.caller(),
            selection,
            url: self.url,
            text: self.text,
        })
    }

    fn resolve(&self, reference: Reference) -> Option<ResolvedLink<'_>> {
        (self.link == Some(reference)).then_some(ResolvedLink {
            caller: self.caller(),
            reference,
            text: self.text,
        })
    }
}

fn create(
    ledger: &mut CaptureLedger,
    access: &Sources<'_>,
    operation: OperationId,
    plan: &Preview,
) -> Location {
    let result = ledger.confirm(
        access,
        operation,
        plan,
        plan.destination(),
        Connection::Online,
    );
    let Ok(Outcome::Created(location)) = result else {
        panic!("expected a new capture, got {result:?}");
    };
    assert_eq!(location.destination, plan.destination());
    location
}

#[test]
fn bounded_clip_keeps_provenance_and_requires_the_reviewed_plain_text() {
    let url = format!("{URL}{}", "a".repeat(LINK_MAX - URL.len()));
    let raw = r#"<p class="lead">Read <b>this</b><img src="https://example.test/pixel"></p>"#;
    let clip = sanitize_web_clip(&url, raw, ImagePolicy::Block).unwrap();
    assert_eq!(clip.html, "<p>Read <b>this</b></p>");
    let mut access = Sources {
        url: clip.source_url,
        ..sources(&clip.html)
    };
    assert!(matches!(
        preview(&access, SECTION, Input::Web(ID)),
        Err(CaptureError::InvalidText)
    ));

    access.text = "Read\r\nthis";
    let plan = preview(&access, SECTION, Input::Web(ID)).unwrap();
    let mut ledger = CaptureLedger::new(SCOPE);
    access.text = "Read\nthis";
    let location = create(&mut ledger, &access, OP, &plan);
    assert_eq!(
        ledger.read(&access, location),
        Ok(View::Web {
            selection: ID,
            url: &url,
            text: "Read\nthis",
        })
    );

    let longer = format!("{url}x");
    for invalid in [longer.as_str(), "https://example.test/articles/../draft"] {
        access.url = invalid;
        assert_eq!(
            sanitize_web_clip(invalid, raw, ImagePolicy::Block),
            Err(NotesError::InvalidLink)
        );
        assert_eq!(plan.scope(&access), Err(CaptureError::InvalidUrl));
        assert_eq!(ledger.read(&access, location), Ok(View::Unavailable));
    }
}

#[test]
fn quick_retry_matches_normalized_text_but_cannot_become_a_clip() {
    let access = sources("Café\nReview");
    let note = normalize_quick_capture(
        access.caller().actor.get(),
        Visibility::Private,
        QuickCapture {
            title: "Review",
            body: " <b>Cafe\u{301}</b>\r\nReview<script>hidden</script> ",
            tags: &[],
            mail_ref: None,
        },
    )
    .unwrap();
    assert_eq!(note.body, "Café\nReview");
    let plan = preview(&access, SECTION, Input::Quick(&note.body)).unwrap();
    let mut ledger = CaptureLedger::new(SCOPE);
    assert_eq!(
        ledger.confirm(&access, OP, &plan, SECTION, Connection::Offline),
        Err(CaptureError::Offline)
    );
    let clip = preview(&access, SECTION, Input::Web(ID)).unwrap();
    assert_eq!(
        ledger.confirm(&access, OP, &clip, SECTION, Connection::Online),
        Err(CaptureError::IdempotencyConflict)
    );
    assert_eq!(ledger.offline_failures(&access), vec![OP]);
    let retry = preview(&access, SECTION, Input::Quick("Café\rReview")).unwrap();
    let location = create(&mut ledger, &access, OP, &retry);
    assert_eq!(
        ledger.read(&access, location),
        Ok(View::Quick("Café\nReview"))
    );
    assert!(ledger.offline_failures(&access).is_empty());
    assert_eq!(
        ledger.confirm(&access, OP, &plan, SECTION, Connection::Online),
        Ok(Outcome::Duplicate(location))
    );
}

#[test]
fn scalar_and_byte_limits_apply_before_newline_folding_and_on_live_reads() {
    let task = Reference::Task(ID);
    for exact in [
        "x".repeat(TEXT_NODE_MAX - 2) + "\r\n",
        "📝".repeat(SEARCH_TEXT_BYTES_MAX / 4),
    ] {
        let access = sources(&exact);
        let mut ledger = CaptureLedger::new(SCOPE);
        let quick = preview(&access, SECTION, Input::Quick(&exact)).unwrap();
        let clip = preview(&access, SECTION, Input::Web(ID)).unwrap();
        let link = preview(&access, SECTION, Input::Link(task)).unwrap();
        let copy = create(&mut ledger, &access, OP, &quick);
        let web = create(&mut ledger, &access, OperationId([2; 16]), &clip);
        let linked = create(&mut ledger, &access, OperationId([3; 16]), &link);
        let folded = exact.replace("\r\n", "\n");
        assert_eq!(
            ledger.read(&access, linked),
            Ok(View::Link {
                reference: task,
                text: &exact
            })
        );
        assert_eq!(
            ledger.read(&access, web),
            Ok(View::Web {
                selection: ID,
                url: URL,
                text: &folded
            })
        );

        let over = format!("{exact}x");
        let changed = sources(&over);
        for input in [Input::Quick(&over), Input::Web(ID)] {
            assert!(matches!(
                preview(&changed, SECTION, input),
                Err(CaptureError::InvalidText)
            ));
        }
        assert_eq!(link.scope(&changed), Err(CaptureError::Unavailable));
        assert_eq!(ledger.read(&changed, linked), Ok(View::Unavailable));
        assert_eq!(ledger.read(&changed, web), Ok(View::Unavailable));
        assert_eq!(ledger.read(&changed, copy), Ok(View::Quick(&folded)));
    }
}

#[test]
fn task_list_accepts_only_note_links_and_never_swaps_or_reattaches_them() {
    let mut access = sources("Review");
    for input in [
        Input::Quick("Review"),
        Input::Web(ID),
        Input::Link(Reference::Task(ID)),
        Input::Link(Reference::File(ID)),
        Input::Link(Reference::Email(ID)),
    ] {
        assert!(matches!(
            preview(&access, LIST, input),
            Err(CaptureError::InvalidDestination)
        ));
    }

    let mut ledger = CaptureLedger::new(SCOPE);
    let original = Reference::PrivateOriginal(ID);
    let shared = Reference::SharedCopy(ID);
    access.link = Some(original);
    let private = preview(&access, LIST, Input::Link(original)).unwrap();
    assert_eq!(private.scope(&access), Ok(&Scope::Link(original)));
    let location = create(&mut ledger, &access, OP, &private);
    assert_eq!(
        ledger.read(&access, location),
        Ok(View::Link {
            reference: original,
            text: "Review",
        })
    );
    access.link = Some(shared);
    let copy = preview(&access, LIST, Input::Link(shared)).unwrap();
    assert_eq!(
        ledger.confirm(&access, OP, &copy, LIST, Connection::Online),
        Err(CaptureError::IdempotencyConflict)
    );
    let second = create(&mut ledger, &access, OperationId([2; 16]), &copy);
    access.text = "Revised";
    assert_eq!(ledger.read(&access, location), Ok(View::Unavailable));
    assert_eq!(
        ledger.read(&access, second),
        Ok(View::Link {
            reference: shared,
            text: "Revised"
        })
    );
    access.link = None;
    access.editor = false;
    assert_eq!(
        ledger.detach(&access, location),
        Err(CaptureError::Unavailable)
    );
    access.editor = true;
    ledger.detach(&access, location).unwrap();
    access.link = Some(original);
    assert_eq!(
        ledger.confirm(&access, OP, &private, LIST, Connection::Online),
        Ok(Outcome::Duplicate(location))
    );
    assert_eq!(ledger.read(&access, location), Ok(View::Detached));
    assert_eq!(ledger.read(&access, second), Ok(View::Unavailable));
}

#[test]
fn detached_links_and_pending_clips_share_the_quick_capture_budget() {
    let access = sources("Review");
    let mut ledger = CaptureLedger::new(SCOPE);
    let link = preview(&access, SECTION, Input::Link(Reference::Task(ID))).unwrap();
    let task = create(&mut ledger, &access, OP, &link);
    ledger.detach(&access, task).unwrap();
    let clip = preview(&access, SECTION, Input::Web(ID)).unwrap();
    let pending = OperationId([2; 16]);
    assert_eq!(
        ledger.confirm(&access, pending, &clip, SECTION, Connection::Offline),
        Err(CaptureError::Offline)
    );
    let quick = preview(&access, SECTION, Input::Quick("Review")).unwrap();
    for n in 1..=MAX_RECEIPTS - 2 {
        create(
            &mut ledger,
            &access,
            OperationId((n as u128).to_be_bytes()),
            &quick,
        );
    }
    let extra = OperationId([3; 16]);
    assert_eq!(
        ledger.confirm(&access, extra, &quick, SECTION, Connection::Online),
        Err(CaptureError::LedgerFull)
    );
    assert_eq!(ledger.offline_failures(&access), vec![pending]);
    let web = create(&mut ledger, &access, pending, &clip);
    assert!(ledger.offline_failures(&access).is_empty());
    assert_eq!(
        ledger.confirm(&access, pending, &clip, SECTION, Connection::Online),
        Ok(Outcome::Duplicate(web))
    );
    assert_eq!(ledger.read(&access, task), Ok(View::Detached));
}
