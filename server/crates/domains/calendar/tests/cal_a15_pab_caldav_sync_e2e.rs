//! A15 (#1016) in-memory client sync with synthetic vCard and iCalendar samples.

use jiff::{civil::date, tz::TimeZone, Timestamp};
use setjoin_calendar::{
    http::contacts_vcard,
    personal_sync::{
        Access, Binding, Denial, Difference, Fields, Groups, Item, LiveGrant, Observation, Outcome,
        Projection, Scope, Session, Version,
    },
    reminder_planner::{Recurrence, Schedule},
    sync_token_guard::CollectionKind::{self, AddressBook, Calendar},
};
use setjoin_calendar_format::parse_component;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

// Deliberately use the same numeric identifiers for both collection kinds.
fn version(kind: CollectionKind, revision: i64) -> Version {
    Version {
        scope: Scope {
            tenant_id: 1,
            owner_id: 2,
            mailbox_id: 3,
            collection_id: 4,
            kind,
        },
        item_id: 5,
        revision,
    }
}

fn client(scope: Scope, device_id: i64, enrollment: i64) -> (Session, LiveGrant) {
    let binding = Binding {
        scope,
        device_id,
        enrollment,
    };
    let grant = LiveGrant {
        binding,
        access: Access::ReadWrite,
        sync_protocol: Some(scope.kind),
    };
    (Session::new(binding).unwrap(), grant)
}

fn sample(source: Version, value: &Projection) -> Observation<'_> {
    Observation { source, value }
}

fn contact(name: &str, categories: &str) -> Projection {
    let card = contacts_vcard::parse(&format!(
        "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:pab-5\r\nFN:{name}\r\n\
         CATEGORIES:{categories}\r\nEND:VCARD\r\n"
    ))
    .unwrap();
    assert_eq!(card.uid, "pab-5");
    // Only the fixture's known labels map to membership in this book.
    let ids: Vec<_> = card
        .categories
        .iter()
        .map(|label| match label.as_str() {
            "Team" => 11,
            "Travel" => 12,
            other => panic!("unknown group {other}"),
        })
        .collect();
    Projection {
        other_fields: Sha256::digest(card.fn_.as_bytes()).into(),
        fields: Fields::Contact {
            groups: Groups::new(&ids).unwrap(),
        },
    }
}

#[test]
fn pab_offline_group_edit_and_delete_cannot_overwrite_a_rename() -> Result<(), Denial> {
    let base = version(AddressBook, 7);
    let renamed = version(AddressBook, 8);
    let resolved = version(AddressBook, 9);
    let (mut desktop, writer) = client(base.scope, 10, 1);
    let (mut phone, mobile) = client(base.scope, 11, 1);
    let original = contact("Sam", "Team");
    let mut item = Item::restore(base, Some(original.clone()))?;
    let (offline, cached) = item.read(&mut phone, mobile)?;
    assert_eq!((offline, cached), (base, Some(&original)));

    let rename = contact("Sam Lee", "Team");
    let pending = contact("Sam", "Team,Travel");
    assert_eq!(
        item.replay(&mut desktop, writer, base, Some(&rename))?,
        Outcome::Applied(renamed)
    );
    assert_eq!(
        item.replay(&mut phone, mobile, offline, Some(&pending))?,
        Outcome::Review(renamed)
    );
    assert_eq!(
        item.replay(&mut phone, mobile, offline, None)?,
        Outcome::Review(renamed)
    );
    assert_eq!(item.read(&mut phone, mobile)?, (renamed, Some(&rename)));

    let merged = contact("Sam Lee", "Travel,Team");
    assert_eq!(
        item.replay(&mut phone, mobile, renamed, Some(&merged))?,
        Outcome::Applied(resolved)
    );
    let reordered = contact("Sam Lee", "Team,Travel");
    assert_eq!(
        item.replay(&mut phone, mobile, renamed, Some(&reordered))?,
        Outcome::Unchanged(resolved)
    );
    let display = sample(resolved, &reordered);
    let exact = item.compare(&mut desktop, writer, display, sample(resolved, &merged))?;
    assert!(!exact.requires_review());
    assert_eq!(
        item.compare(&mut desktop, writer, display, sample(renamed, &rename)),
        Err(Denial::WrongItem)
    );
    let report = item.compare(&mut desktop, writer, display, sample(resolved, &rename))?;
    assert!(report.requires_review());
    assert!(report.display.is_empty());
    assert_eq!(report.export, BTreeSet::from([Difference::ContactGroups]));
    assert_eq!(item.read(&mut desktop, writer)?, (resolved, Some(&merged)));
    Ok(())
}

fn event(schedule: Schedule, reminder_seconds_before: Option<i64>) -> Projection {
    Projection {
        other_fields: [2; 32],
        fields: Fields::Event {
            schedule,
            reminder_seconds_before,
        },
    }
}

fn weekly() -> Schedule {
    Schedule {
        start: date(2026, 3, 1).at(9, 0, 0, 0),
        zone: TimeZone::get("America/New_York").unwrap(),
        recurrence: Recurrence::Weekly,
    }
}

#[test]
fn caldav_utc_export_matches_the_first_start_but_drifts_after_dst() -> Result<(), Denial> {
    let source = version(Calendar, 7);
    let (mut phone, grant) = client(source.scope, 11, 1);
    let local = weekly();
    let original = event(local.clone(), Some(900));
    let item = Item::restore(source, Some(original.clone()))?;
    let exported = parse_component(
        "BEGIN:VEVENT\r\nUID:event-5\r\nDTSTART:20260301T140000Z\r\n\
         RRULE:FREQ=WEEKLY\r\nEND:VEVENT\r\n",
    )
    .unwrap();
    assert_eq!(exported.uid, "event-5");
    assert_eq!(exported.rrule, "FREQ=WEEKLY");
    let first = Timestamp::from_second(exported.start.unwrap()).unwrap();
    assert_eq!(first, local.zone.to_timestamp(local.start).unwrap());
    let utc = Schedule {
        start: TimeZone::UTC.to_datetime(first),
        zone: TimeZone::UTC,
        recurrence: Recurrence::Weekly,
    };
    assert_eq!(
        local.next_after(first).unwrap(),
        Some("2026-03-08T13:00:00Z".parse::<Timestamp>().unwrap())
    );
    assert_eq!(
        utc.next_after(first).unwrap(),
        Some("2026-03-08T14:00:00Z".parse::<Timestamp>().unwrap())
    );

    let display = event(
        Schedule {
            recurrence: Recurrence::Once,
            ..local
        },
        Some(900),
    );
    let export = event(utc, None);
    let report = item.compare(
        &mut phone,
        grant,
        sample(source, &display),
        sample(source, &export),
    )?;
    assert_eq!(report.display, BTreeSet::from([Difference::Recurrence]));
    assert_eq!(
        report.export,
        BTreeSet::from([
            Difference::Start,
            Difference::TimeZone,
            Difference::Reminder,
        ])
    );
    assert_eq!(item.read(&mut phone, grant)?, (source, Some(&original)));
    Ok(())
}

#[test]
fn caldav_invalid_wall_times_do_not_consume_the_offline_revision() -> Result<(), Denial> {
    let base = version(Calendar, 7);
    let next = version(Calendar, 8);
    let (mut phone, grant) = client(base.scope, 11, 1);
    let original = event(weekly(), None);
    let mut item = Item::restore(base, Some(original.clone()))?;
    for start in [
        date(2026, 3, 8).at(2, 30, 0, 0),
        date(2026, 11, 1).at(1, 30, 0, 0),
    ] {
        let invalid = event(Schedule { start, ..weekly() }, Some(900));
        assert_eq!(
            item.replay(&mut phone, grant, base, Some(&invalid)),
            Err(Denial::InvalidSchedule)
        );
        assert_eq!(item.read(&mut phone, grant)?, (base, Some(&original)));
    }
    let corrected = event(weekly(), Some(900));
    assert_eq!(
        item.replay(&mut phone, grant, base, Some(&corrected))?,
        Outcome::Applied(next)
    );
    assert_eq!(item.read(&mut phone, grant)?, (next, Some(&corrected)));
    Ok(())
}

#[test]
fn matching_ids_cannot_transfer_a_delete_between_book_and_calendar() -> Result<(), Denial> {
    let book = version(AddressBook, 7);
    let calendar = version(Calendar, 7);
    let (mut contacts, carddav) = client(book.scope, 10, 1);
    let (mut events, caldav) = client(calendar.scope, 10, 1);
    let original = event(weekly(), Some(900));
    let mut item = Item::restore(calendar, Some(original.clone()))?;
    assert_eq!(item.read(&mut contacts, carddav), Err(Denial::InvalidScope));
    assert_eq!(item.read(&mut events, carddav), Err(Denial::WrongBinding));
    let wrong_protocol = LiveGrant {
        sync_protocol: carddav.sync_protocol,
        ..caldav
    };
    assert_eq!(
        item.replay(&mut events, wrong_protocol, calendar, None),
        Err(Denial::UnsupportedProtocol)
    );
    assert_eq!(
        item.replay(&mut events, caldav, book, None),
        Err(Denial::WrongItem)
    );
    assert_eq!(item.read(&mut events, caldav)?, (calendar, Some(&original)));
    Ok(())
}

#[test]
fn reenrollment_cannot_restore_an_item_deleted_while_offline() -> Result<(), Denial> {
    for (kind, original) in [
        (AddressBook, contact("Sam", "Team")),
        (Calendar, event(weekly(), None)),
    ] {
        let base = version(kind, 7);
        let deleted = version(kind, 8);
        let (mut phone, grant) = client(base.scope, 11, 1);
        let (mut desktop, writer) = client(base.scope, 10, 1);
        let mut item = Item::restore(base, Some(original))?;
        let (cached, value) = item.read(&mut phone, grant)?;
        let pending = value.unwrap().clone();
        let removed = LiveGrant {
            access: Access::Removed,
            ..grant
        };
        assert_eq!(item.read(&mut phone, removed), Err(Denial::AccountRemoved));
        assert_eq!(
            item.replay(&mut desktop, writer, base, None)?,
            Outcome::Applied(deleted)
        );
        let (saved, value) = item.read(&mut desktop, writer)?;
        assert_eq!((saved, value), (deleted, None));
        let mut restored = Item::restore(saved, value.cloned())?;
        assert_eq!(
            restored.replay(&mut phone, grant, cached, Some(&pending)),
            Err(Denial::AccountRemoved)
        );
        let (mut fresh, renewed) = client(base.scope, 11, 2);
        assert_eq!(restored.read(&mut fresh, grant), Err(Denial::WrongBinding));
        let reader = LiveGrant {
            access: Access::ReadOnly,
            ..renewed
        };
        assert_eq!(
            restored.replay(&mut fresh, reader, cached, Some(&pending)),
            Err(Denial::ReadOnly)
        );
        for revision in [cached, deleted] {
            assert_eq!(
                restored.replay(&mut fresh, renewed, revision, Some(&pending))?,
                Outcome::Tombstone(deleted)
            );
        }
        assert_eq!(restored.read(&mut fresh, renewed)?, (deleted, None));
    }
    Ok(())
}
