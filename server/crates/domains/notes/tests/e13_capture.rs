#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, OperationId};
use setjoin_notes::canonical::{LINK_MAX, TEXT_NODE_MAX};
use setjoin_notes::capture::{
    preview, Access, Caller, CaptureError, CaptureLedger, Connection, CreateGrant, Destination, Id,
    Input, LedgerScope, Location, Outcome, Preview, Reference, ResolvedLink, Scope, View,
    WebSelection,
};

const ID: Id = Id::MIN;
const LEDGER: LedgerScope = LedgerScope {
    tenant: ID,
    ledger: ID,
};
const SECTION: Destination = Destination::Section(ID);
const LIST: Destination = Destination::TaskList(ID);
const OP: OperationId = OperationId([1; 16]);
const URL: &str = "https://example.test/2024-06-15";

struct Grants<'a> {
    actor: ActorId,
    create: bool,
    read: bool,
    edit: bool,
    clip: Option<(&'a str, &'a str)>,
    reference: Option<(Reference, &'a str)>,
}

fn grants(actor: i64) -> Grants<'static> {
    Grants {
        actor: ActorId::new(actor).unwrap(),
        create: true,
        read: true,
        edit: true,
        clip: None,
        reference: None,
    }
}

impl Access for Grants<'_> {
    fn caller(&self) -> Caller {
        Caller {
            scope: LEDGER,
            actor: self.actor,
        }
    }

    fn create_grant(&self, destination: Destination) -> Option<CreateGrant> {
        self.create.then_some(CreateGrant {
            caller: self.caller(),
            destination,
            generation: ID,
        })
    }

    fn can_read(&self, _: Location) -> bool {
        self.read
    }

    fn can_edit(&self, _: Location) -> bool {
        self.edit
    }

    fn web_selection(&self, id: Id) -> Option<WebSelection<'_>> {
        let (url, text) = self.clip?;
        (id == ID).then_some(WebSelection {
            caller: self.caller(),
            selection: id,
            url,
            text,
        })
    }

    fn resolve(&self, reference: Reference) -> Option<ResolvedLink<'_>> {
        let (granted, text) = self.reference?;
        (reference == granted).then_some(ResolvedLink {
            caller: self.caller(),
            reference,
            text,
        })
    }
}

fn confirm(
    ledger: &mut CaptureLedger,
    access: &Grants<'_>,
    plan: &Preview,
) -> Result<Outcome, CaptureError> {
    ledger.confirm(access, OP, plan, plan.destination(), Connection::Online)
}

fn create(ledger: &mut CaptureLedger, access: &Grants<'_>, plan: &Preview) -> Location {
    let Outcome::Created(location) = confirm(ledger, access, plan).unwrap() else {
        panic!("expected a new capture");
    };
    assert_eq!(location.destination, plan.destination());
    location
}

#[test]
fn quick_capture_binds_actor_section_and_copy_before_confirming() {
    let mut access = grants(1);
    let other = grants(2);
    let mut ledger = CaptureLedger::new(LEDGER);
    let plan = preview(&access, SECTION, Input::Quick("First\r\n第二行")).unwrap();
    assert_eq!(
        plan.scope(&access),
        Ok(&Scope::Quick("First\n第二行".into()))
    );
    assert_eq!(plan.scope(&other), Err(CaptureError::Unavailable));
    assert_eq!(
        confirm(&mut ledger, &other, &plan),
        Err(CaptureError::Unavailable)
    );
    let elsewhere = Destination::Section(Id::new(2).unwrap());
    assert_eq!(
        ledger.confirm(&access, OP, &plan, elsewhere, Connection::Online),
        Err(CaptureError::PreviewChanged)
    );
    assert_eq!(
        ledger.confirm(
            &access,
            OperationId([0; 16]),
            &plan,
            SECTION,
            Connection::Online
        ),
        Err(CaptureError::InvalidOperation)
    );
    access.create = false;
    assert_eq!(
        confirm(&mut ledger, &access, &plan),
        Err(CaptureError::Unavailable)
    );
    access.create = true;
    let location = create(&mut ledger, &access, &plan);
    assert_eq!(
        ledger.read(&access, location),
        Ok(View::Quick("First\n第二行"))
    );
    let forged = Location {
        destination: elsewhere,
        ..location
    };
    assert_eq!(ledger.read(&access, forged), Err(CaptureError::Unavailable));
    assert_eq!(
        ledger.detach(&access, location),
        Err(CaptureError::Unavailable)
    );
    let moved = preview(&access, elsewhere, Input::Quick("First\n第二行")).unwrap();
    assert_eq!(
        confirm(&mut ledger, &access, &moved),
        Err(CaptureError::IdempotencyConflict)
    );
}

#[test]
fn offline_failure_is_private_and_retries_are_idempotent() {
    let access = grants(1);
    let other = grants(2);
    let mut ledger = CaptureLedger::new(LEDGER);
    let plan = preview(&access, SECTION, Input::Quick("original")).unwrap();
    assert_eq!(
        ledger.confirm(&access, OP, &plan, SECTION, Connection::Offline),
        Err(CaptureError::Offline)
    );
    assert!(ledger.offline_failed(&access, OP));
    assert!(!ledger.offline_failed(&other, OP));
    assert_eq!(ledger.offline_failures(&access), vec![OP]);
    assert!(ledger.offline_failures(&other).is_empty());
    let changed = preview(&access, SECTION, Input::Quick("changed")).unwrap();
    assert_eq!(
        confirm(&mut ledger, &access, &changed),
        Err(CaptureError::IdempotencyConflict)
    );
    assert!(ledger.offline_failed(&access, OP));
    let location = create(&mut ledger, &access, &plan);
    assert!(!ledger.offline_failed(&access, OP));
    assert!(ledger.offline_failures(&access).is_empty());
    let retry = preview(&access, SECTION, Input::Quick("original")).unwrap();
    assert_eq!(
        confirm(&mut ledger, &access, &retry),
        Ok(Outcome::Duplicate(location))
    );
    let separate = preview(&other, SECTION, Input::Quick("original")).unwrap();
    assert_ne!(create(&mut ledger, &other, &separate), location);
}

#[test]
fn offline_task_retry_requires_live_access_and_cannot_substitute_a_file() {
    let mut access = grants(1);
    let mut ledger = CaptureLedger::new(LEDGER);
    let task = Reference::Task(ID);
    access.reference = Some((task, "before disconnect"));
    let plan = preview(&access, SECTION, Input::Link(task)).unwrap();
    assert_eq!(
        ledger.confirm(&access, OP, &plan, SECTION, Connection::Offline),
        Err(CaptureError::Offline)
    );
    access.reference = None;
    assert_eq!(
        confirm(&mut ledger, &access, &plan),
        Err(CaptureError::Unavailable)
    );
    assert_eq!(ledger.offline_failures(&access), vec![OP]);

    let file = Reference::File(ID);
    access.reference = Some((file, "different source"));
    let changed = preview(&access, SECTION, Input::Link(file)).unwrap();
    assert_eq!(
        confirm(&mut ledger, &access, &changed),
        Err(CaptureError::IdempotencyConflict)
    );
    assert!(ledger.offline_failed(&access, OP));
    access.reference = Some((task, "after reconnect"));
    let location = create(&mut ledger, &access, &plan);
    assert!(ledger.offline_failures(&access).is_empty());
    assert_eq!(
        ledger.read(&access, location),
        Ok(View::Link {
            reference: task,
            text: "after reconnect"
        })
    );
}

#[test]
fn web_selection_cannot_change_between_preview_confirmation_and_read() {
    let mut access = grants(1);
    let mut ledger = CaptureLedger::new(LEDGER);
    assert!(matches!(
        preview(&access, SECTION, Input::Web(ID)),
        Err(CaptureError::Unavailable)
    ));
    access.clip = Some((URL, "one\r\ntwo"));
    let plan = preview(&access, SECTION, Input::Web(ID)).unwrap();
    assert_eq!(
        plan.scope(&access),
        Ok(&Scope::Web {
            selection: ID,
            url: URL.into(),
            text: "one\ntwo".into(),
        })
    );
    access.clip = Some(("https://other.test/a", "one\ntwo"));
    assert_eq!(
        confirm(&mut ledger, &access, &plan),
        Err(CaptureError::PreviewChanged)
    );
    access.clip = Some((URL, "one\ntwo"));
    let location = create(&mut ledger, &access, &plan);
    assert_eq!(
        ledger.read(&access, location),
        Ok(View::Web {
            selection: ID,
            url: URL,
            text: "one\ntwo",
        })
    );
    access.clip = Some((URL, "different"));
    assert_eq!(ledger.read(&access, location), Ok(View::Unavailable));
    let changed = preview(&access, SECTION, Input::Web(ID)).unwrap();
    assert_eq!(
        confirm(&mut ledger, &access, &changed),
        Err(CaptureError::IdempotencyConflict)
    );
    access.clip = None;
    assert_eq!(ledger.read(&access, location), Ok(View::Unavailable));
    assert_eq!(plan.scope(&access), Err(CaptureError::Unavailable));
    assert_eq!(
        confirm(&mut ledger, &access, &plan),
        Err(CaptureError::Unavailable)
    );
}

#[test]
fn web_rejects_ambiguous_provenance_markup_controls_and_oversize_text() {
    let long_url = format!("{URL}/{}", "a".repeat(LINK_MAX));
    for url in [
        "",
        "javascript:alert(1)",
        "data:text/html,x",
        "file:///tmp/a",
        "mailto:a@example.test",
        "//example.test/",
        "https:///missing",
        "https://name:pass@example.test/",
        "https://example.test:443/a",
        "https://example.test\\@other.test",
        "https://example..test/",
        "https://-example.test/",
        "https://example.test/../x",
        "https://example.test/%0a",
        "https://example.test/\t",
        "https://example.test/?token=x",
        "https://example.test/#secret",
        &long_url,
    ] {
        let access = Grants {
            clip: Some((url, "text")),
            ..grants(1)
        };
        assert!(matches!(
            preview(&access, SECTION, Input::Web(ID)),
            Err(CaptureError::InvalidUrl)
        ));
    }
    let too_long = "a".repeat(TEXT_NODE_MAX + 1);
    for text in [
        " \t\n",
        "<script>x</script>",
        "<img src=x onerror=x>",
        "x\0",
        "a\u{202e}b",
        &too_long,
    ] {
        let access = Grants {
            clip: Some((URL, text)),
            ..grants(1)
        };
        assert!(matches!(
            preview(&access, SECTION, Input::Web(ID)),
            Err(CaptureError::InvalidText)
        ));
    }
}

#[test]
fn both_task_directions_and_file_references_resolve_only_live_content() {
    for (reference, destination) in [
        (Reference::Task(ID), SECTION),
        (Reference::File(ID), SECTION),
        (Reference::Email(ID), SECTION),
        (Reference::PrivateOriginal(ID), LIST),
        (Reference::SharedCopy(ID), LIST),
    ] {
        let mut ledger = CaptureLedger::new(LEDGER);
        let mut access = grants(1);
        access.reference = Some((reference, "first"));
        let plan = preview(&access, destination, Input::Link(reference)).unwrap();
        assert_eq!(plan.scope(&access), Ok(&Scope::Link(reference)));
        access.reference = None;
        assert_eq!(
            confirm(&mut ledger, &access, &plan),
            Err(CaptureError::Unavailable)
        );
        access.reference = Some((reference, "first"));
        let location = create(&mut ledger, &access, &plan);
        let mut reader = grants(2);
        assert_eq!(ledger.read(&reader, location), Ok(View::Unavailable));
        reader.reference = Some((reference, "current"));
        assert_eq!(
            ledger.read(&reader, location),
            Ok(View::Link {
                reference,
                text: "current"
            })
        );
        reader.read = false;
        assert_eq!(
            ledger.read(&reader, location),
            Err(CaptureError::Unavailable)
        );
        access.read = false;
        assert_eq!(
            confirm(&mut ledger, &access, &plan),
            Err(CaptureError::Unavailable)
        );
        access.read = true;
        access.reference = None;
        assert_eq!(ledger.read(&access, location), Ok(View::Unavailable));
        assert_eq!(
            confirm(&mut ledger, &access, &plan),
            Err(CaptureError::Unavailable)
        );
        access.edit = false;
        assert_eq!(
            ledger.detach(&access, location),
            Err(CaptureError::Unavailable)
        );
        access.edit = true;
        ledger.detach(&access, location).unwrap();
        access.reference = Some((reference, "restored"));
        assert_eq!(
            confirm(&mut ledger, &access, &plan),
            Ok(Outcome::Duplicate(location))
        );
        assert_eq!(ledger.read(&access, location), Ok(View::Detached));
    }
}

#[test]
fn equal_ids_never_substitute_for_another_grant_or_turn_a_task_into_a_note_source() {
    let mut access = grants(1);
    access.reference = Some((Reference::PrivateOriginal(ID), "private"));
    for denied in [
        Reference::SharedCopy(ID),
        Reference::Email(ID),
        Reference::Task(ID),
    ] {
        assert!(matches!(
            preview(&access, SECTION, Input::Link(denied)),
            Err(CaptureError::Unavailable)
        ));
    }
    assert!(matches!(
        preview(&access, LIST, Input::Link(Reference::SharedCopy(ID))),
        Err(CaptureError::Unavailable)
    ));
    access.reference = Some((Reference::Task(ID), "task"));
    assert!(matches!(
        preview(&access, LIST, Input::Link(Reference::Task(ID))),
        Err(CaptureError::InvalidDestination)
    ));
}
