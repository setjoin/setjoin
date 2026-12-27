#![forbid(unsafe_code)]

use super::*;
use crate::canonical::{SEARCH_TEXT_BYTES_MAX, TEXT_NODE_MAX};

const LOCAL: LedgerScope = LedgerScope {
    tenant: Id::MIN,
    ledger: Id::MIN,
};
const FOREIGN: LedgerScope = LedgerScope {
    tenant: Id::MAX,
    ..LOCAL
};
const SECTION: Destination = Destination::Section(Id::MIN);
const TASK: Reference = Reference::Task(Id::MIN);
const OP: OperationId = OperationId([1; 16]);

// Deliberately return the supplied rows even for a mismatched lookup.
struct Snapshot<'a> {
    caller: Caller,
    grant: CreateGrant,
    source: Caller,
    reference: Reference,
    selection: Id,
    text: &'a str,
}

fn snapshot(scope: LedgerScope) -> Snapshot<'static> {
    let caller = Caller {
        scope,
        actor: ActorId::new(1).unwrap(),
    };
    Snapshot {
        caller,
        grant: CreateGrant {
            caller,
            destination: SECTION,
            generation: Id::MIN,
        },
        source: caller,
        reference: TASK,
        selection: Id::MIN,
        text: "synthetic source",
    }
}

impl Access for Snapshot<'_> {
    fn caller(&self) -> Caller {
        self.caller
    }

    fn create_grant(&self, _: Destination) -> Option<CreateGrant> {
        Some(self.grant)
    }

    fn can_read(&self, _: Location) -> bool {
        true
    }

    fn can_edit(&self, _: Location) -> bool {
        true
    }

    fn web_selection(&self, _: Id) -> Option<WebSelection<'_>> {
        Some(WebSelection {
            caller: self.source,
            selection: self.selection,
            url: "https://example.test/clip",
            text: self.text,
        })
    }

    fn resolve(&self, _: Reference) -> Option<ResolvedLink<'_>> {
        Some(ResolvedLink {
            caller: self.source,
            reference: self.reference,
            text: self.text,
        })
    }
}

fn create(ledger: &mut CaptureLedger, access: &Snapshot<'_>, plan: &Preview) -> Location {
    let result = ledger.confirm(access, OP, plan, SECTION, Connection::Online);
    let Ok(Outcome::Created(location)) = result else {
        panic!("expected creation, got {result:?}");
    };
    location
}

#[test]
fn equal_local_ids_do_not_alias_across_tenants_or_ledger_lifetimes() {
    let local = snapshot(LOCAL);
    let mut ledger = CaptureLedger::new(LOCAL);
    let plan = preview(&local, SECTION, Input::Link(TASK)).unwrap();
    let location = create(&mut ledger, &local, &plan);
    for scope in [
        FOREIGN,
        LedgerScope {
            ledger: Id::MAX,
            ..LOCAL
        },
    ] {
        let other = snapshot(scope);
        let mut separate = CaptureLedger::new(scope);
        let other_plan = preview(&other, SECTION, Input::Link(TASK)).unwrap();
        assert_eq!(plan.scope(&other), Err(CaptureError::Unavailable));
        assert_eq!(
            ledger.confirm(&other, OP, &other_plan, SECTION, Connection::Online),
            Err(CaptureError::Unavailable)
        );
        assert_eq!(
            separate.confirm(&other, OP, &other_plan, SECTION, Connection::Offline),
            Err(CaptureError::Offline)
        );
        assert!(separate.offline_failures(&local).is_empty());
        assert!(!separate.offline_failed(&local, OP));
        let other_location = create(&mut separate, &other, &other_plan);
        assert_ne!(location, other_location);
        for (viewer, target) in [(&other, location), (&local, other_location)] {
            assert_eq!(ledger.read(viewer, target), Err(CaptureError::Unavailable));
            assert_eq!(
                ledger.detach(viewer, target),
                Err(CaptureError::Unavailable)
            );
        }
    }
    assert!(matches!(
        ledger.read(&local, location),
        Ok(View::Link { .. })
    ));
}

#[test]
fn recheck_the_exact_source_on_preview_replay_and_read() {
    for input in [Input::Link(TASK), Input::Web(Id::MIN)] {
        let mut access = snapshot(LOCAL);
        let mut ledger = CaptureLedger::new(LOCAL);
        let plan = preview(&access, SECTION, input).unwrap();
        let location = create(&mut ledger, &access, &plan);
        for source in [
            snapshot(FOREIGN).caller,
            Caller {
                actor: ActorId::new(2).unwrap(),
                ..access.caller
            },
        ] {
            access.source = source;
            assert_eq!(plan.scope(&access), Err(CaptureError::Unavailable));
            assert_eq!(
                ledger.confirm(&access, OP, &plan, SECTION, Connection::Online),
                Err(CaptureError::Unavailable)
            );
            assert_eq!(ledger.read(&access, location), Ok(View::Unavailable));
        }
        access.source = access.caller;
        access.reference = Reference::File(Id::MIN);
        access.selection = Id::MAX;
        assert_eq!(plan.scope(&access), Err(CaptureError::Unavailable));
        assert_eq!(ledger.read(&access, location), Ok(View::Unavailable));
    }
}

#[test]
fn wrong_target_or_rotated_grant_cannot_redirect_an_offline_retry() {
    let mut access = snapshot(LOCAL);
    let mut ledger = CaptureLedger::new(LOCAL);
    let plan = preview(&access, SECTION, Input::Link(TASK)).unwrap();
    assert_eq!(
        ledger.confirm(&access, OP, &plan, SECTION, Connection::Offline),
        Err(CaptureError::Offline)
    );
    access.grant.caller.scope = FOREIGN;
    assert_eq!(plan.scope(&access), Err(CaptureError::Unavailable));
    access.grant.caller = access.caller;
    access.grant.destination = Destination::Section(Id::MAX);
    assert_eq!(plan.scope(&access), Err(CaptureError::Unavailable));
    access.grant.destination = SECTION;
    access.grant.generation = Id::MAX;
    assert_eq!(
        ledger.confirm(&access, OP, &plan, SECTION, Connection::Online),
        Err(CaptureError::PreviewChanged)
    );
    let fresh = preview(&access, SECTION, Input::Link(TASK)).unwrap();
    assert_eq!(
        ledger.confirm(&access, OP, &fresh, SECTION, Connection::Online),
        Err(CaptureError::IdempotencyConflict)
    );
    assert_eq!(ledger.offline_failures(&access), vec![OP]);
    assert!(ledger.records.is_empty());
}

#[test]
fn invalid_live_task_text_is_redacted_in_full() {
    let access = snapshot(LOCAL);
    let mut ledger = CaptureLedger::new(LOCAL);
    let plan = preview(&access, SECTION, Input::Link(TASK)).unwrap();
    let location = create(&mut ledger, &access, &plan);
    let max = "a".repeat(TEXT_NODE_MAX);
    let long = format!("{max}a");
    let wide = "📝".repeat(SEARCH_TEXT_BYTES_MAX / 4);
    let oversized = format!("{wide}a");
    for text in [max.as_str(), wide.as_str()] {
        let current = Snapshot {
            text,
            ..snapshot(LOCAL)
        };
        assert_eq!(
            ledger.read(&current, location),
            Ok(View::Link {
                reference: TASK,
                text
            })
        );
    }
    for text in ["", "a\0b", "<b>markup", "a\u{202e}", &long, &oversized] {
        let current = Snapshot {
            text,
            ..snapshot(LOCAL)
        };
        assert!(matches!(
            preview(&current, SECTION, Input::Link(TASK)),
            Err(CaptureError::Unavailable)
        ));
        assert_eq!(ledger.read(&current, location), Ok(View::Unavailable));
    }
}

#[test]
fn capacity_preserves_reservations_and_allows_exactly_one_record_per_key() {
    let access = snapshot(LOCAL);
    let mut ledger = CaptureLedger::new(LOCAL);
    let plan = preview(&access, SECTION, Input::Link(TASK)).unwrap();
    for n in 1..=MAX_RECEIPTS {
        let op = OperationId((n as u128).to_be_bytes());
        assert_eq!(
            ledger.confirm(&access, op, &plan, SECTION, Connection::Offline),
            Err(CaptureError::Offline)
        );
    }
    let pending = ledger.offline_failures(&access);
    assert_eq!(pending.len(), MAX_RECEIPTS);
    for connection in [Connection::Online, Connection::Offline] {
        assert_eq!(
            ledger.confirm(&access, OP, &plan, SECTION, connection),
            Err(CaptureError::LedgerFull)
        );
    }
    assert_eq!(ledger.offline_failures(&access), pending);
    for op in pending {
        let result = ledger.confirm(&access, op, &plan, SECTION, Connection::Online);
        let Ok(Outcome::Created(location)) = result else {
            panic!("reserved operation failed: {result:?}");
        };
        assert_eq!(
            ledger.confirm(&access, op, &plan, SECTION, Connection::Offline),
            Ok(Outcome::Duplicate(location))
        );
    }
    assert!(ledger.offline_failures(&access).is_empty());
    assert_eq!(ledger.records.len(), MAX_RECEIPTS);
    assert_eq!(
        ledger.confirm(&access, OP, &plan, SECTION, Connection::Online),
        Err(CaptureError::LedgerFull)
    );
}
