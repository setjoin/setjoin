//! E02 (#1036) Outlook package correction and recovery against one in-memory owner ledger.

use serde_json::{json, Value};
use setjoin_notes::canonical::{search_text, NotesError};
use setjoin_notes::outlook_import::plan::{
    Access, Decision, Diff, Error, Failure as RecordFailure, Ledger, Origin, Scope, Target,
};
use setjoin_notes::outlook_import_recovery::{Failure, Plan, Recovery, Status, WriteFailure};
use setjoin_notes::uuid_text;
use std::cmp::Ordering;

fn owner() -> Access<'static> {
    Access {
        scope: Scope {
            tenant_id: 7,
            owner_id: 23,
        },
        actor_id: 23,
        owned_target: Some(Target::QuickNotes),
        private_originals: &[("work", "a"), ("work", "b"), ("personal", "a")],
        shared_copies: &[],
    }
}

fn note(account: &str, item: &str) -> Value {
    json!({
        "sourceAccountKey": account,
        "sourceItemId": item,
        "sourceModifiedAt": "2024-02-29T10:00:00Z",
        "title": "  Site visit  ",
        "categories": [" Field  work ", "field work", "Travel"],
        "color": "blue",
        "content": {
            "type": "doc",
            "content": [{"type": "paragraph", "content": [
                {"type": "text", "text": "Meet at the east gate"}
            ]}]
        }
    })
}

fn quick_notes(items: &[Value]) -> Vec<u8> {
    json!({"targetMode": "quick_notes", "items": items})
        .to_string()
        .into_bytes()
}

fn statuses(plan: &Plan) -> Vec<Status> {
    plan.items.iter().map(|item| item.status).collect()
}

#[test]
fn correcting_quarantined_rows_preserves_successes_and_rechecks_duplicates() -> Result<(), Error> {
    use Decision::{Correct, Duplicate, Imported, Pending};
    use RecordFailure::{InvalidTimestamp, MailReference, MissingIdentity};

    let access = owner();
    let mut ledger = Ledger::new(access.scope)?;
    let a = note("work", "a");
    let b = note("work", "b");
    let mut bad_date = b.clone();
    bad_date["sourceModifiedAt"] = json!("2025-02-29T10:00:00Z");
    let mut linked = a.clone();
    linked["mailRefs"] = json!([]);
    let raw = quick_notes(&[bad_date, a.clone(), linked.clone(), json!({})]);
    let mut batch = ledger.stage(&access, Origin::PrivateOriginal, &raw)?;
    assert!(matches!(
        batch.plan(&access)?.as_slice(),
        [
            Correct(InvalidTimestamp),
            Pending(_),
            Correct(MailReference),
            Correct(MissingIdentity)
        ]
    ));
    batch.record_committed(&access, 2)?;

    // A rejected replacement must leave both the original diagnosis and the receipt intact.
    assert_eq!(
        batch.correct(&access, 1, linked.to_string().as_bytes()),
        Err(Error::BadReplacement(MailReference))
    );
    assert_eq!(
        batch.correct(&access, 4, note("personal", "b").to_string().as_bytes()),
        Err(Error::Denied)
    );
    assert_eq!(
        batch.plan(&access)?,
        [
            Correct(InvalidTimestamp),
            Imported,
            Correct(MailReference),
            Correct(MissingIdentity)
        ]
    );

    batch.correct(&access, 1, b.to_string().as_bytes())?;
    batch.correct(&access, 3, a.to_string().as_bytes())?;
    batch.correct(&access, 4, b.to_string().as_bytes())?;
    let plan = batch.plan(&access)?;
    let [Pending(repaired), Imported, Duplicate, Decision::WaitingFor(1)] = plan.as_slice() else {
        panic!("unexpected plan after correction: {plan:?}");
    };
    assert_eq!(repaired.source.item, "b");
    assert_eq!(
        repaired.modified_at.as_deref(),
        Some("2024-02-29T10:00:00Z")
    );
    assert_eq!(repaired.page.title, "Site visit");
    assert_eq!(repaired.page.categories, ["Field work", "Travel"]);
    assert_eq!(repaired.page.color.as_deref(), Some("blue"));
    assert_eq!(
        search_text(&repaired.page.content).as_deref(),
        Ok("Meet at the east gate")
    );
    assert_eq!(batch.record_committed(&access, 4), Err(Error::NotPending));
    batch.record_committed(&access, 1)?;
    assert_eq!(
        batch.plan(&access)?,
        [Imported, Imported, Duplicate, Duplicate]
    );

    // Replaying the original package cannot turn malformed rows into duplicates.
    let original = Recovery::stage(&mut ledger, &access, [2; 16], Origin::PrivateOriginal, &raw)?;
    let report = original.plan(&access)?;
    assert_eq!(
        statuses(&report),
        [
            Status::Failed(Failure::Record(InvalidTimestamp)),
            Status::Duplicate,
            Status::Failed(Failure::Record(MailReference)),
            Status::Failed(Failure::Record(MissingIdentity)),
        ]
    );
    assert_eq!(report.resume_cursor(), None);

    let clean = quick_notes(&[a, b]);
    let replay = Recovery::stage(
        &mut ledger,
        &access,
        [1; 16],
        Origin::PrivateOriginal,
        &clean,
    )?;
    let report = replay.plan(&access)?;
    assert_eq!(statuses(&report), [Status::Duplicate, Status::Duplicate]);
    assert_eq!(report.resume_cursor(), None);
    Ok(())
}

#[test]
fn retry_reconciles_an_earlier_gap_without_reimporting_another_account() -> Result<(), Error> {
    use Status::{AwaitingConfirmation, Duplicate, Failed, Imported, Pending, WaitingFor};

    let access = owner();
    let mut ledger = Ledger::new(access.scope)?;
    let original = note("work", "a");
    let mut drift = original.clone();
    drift["sourceModifiedAt"] = json!("2024-03-01T10:00:00Z");
    let mut edited = drift.clone();
    edited["content"]["content"][0]["content"][0]["text"] = json!("Use the west gate");
    let raw = quick_notes(&[original, note("personal", "a"), drift, edited]);
    let mut run = Recovery::stage(&mut ledger, &access, [2; 16], Origin::PrivateOriginal, &raw)?;
    let initial = run.plan(&access)?;
    assert_eq!(
        statuses(&initial),
        [Pending, Pending, WaitingFor(1), WaitingFor(1)]
    );
    let first = initial.items[0].cursor;
    let second = initial.items[1].cursor;
    run.begin(&access, first)?;
    run.begin(&access, second)?;
    run.finish(&access, second, Ok([8; 16]))?;

    let interrupted = run.plan(&access)?;
    assert_eq!(interrupted.resume_cursor(), Some(first));
    assert_eq!(interrupted.items[0].status, AwaitingConfirmation);
    assert_eq!(run.begin(&access, first), Err(Error::NotPending));
    let abort = WriteFailure::SerializationFailure;
    run.finish(&access, first, Err(abort))?;
    let failed = run.plan(&access)?;
    assert_eq!(
        statuses(&failed),
        [
            Failed(Failure::Write(abort)),
            Imported([8; 16]),
            WaitingFor(1),
            WaitingFor(1)
        ]
    );
    let retry = failed.resume_cursor().expect("confirmed abort can retry");
    assert_eq!(retry.ordinal, 1);
    assert_eq!(retry.source_digest, first.source_digest);
    assert_ne!(retry, first);
    run.begin(&access, retry)?;
    assert_eq!(
        run.finish(&access, first, Ok([9; 16])),
        Err(Error::NotPending)
    );
    run.finish(&access, retry, Ok([7; 16]))?;
    let done = run.plan(&access)?;
    assert_eq!(
        statuses(&done),
        [
            Imported([7; 16]),
            Imported([8; 16]),
            Duplicate,
            Failed(Failure::Conflict)
        ]
    );
    assert_eq!(done.resume_cursor(), None);

    // The newer timestamp on the duplicate must not replace the original receipt.
    let replay = ledger.stage(&access, Origin::PrivateOriginal, &raw)?;
    assert_eq!(
        replay.plan(&access)?,
        [
            Decision::Duplicate,
            Decision::Duplicate,
            Decision::Duplicate,
            Decision::Conflict(Diff {
                title: false,
                content: true,
                categories: false,
                color: false,
                modified: Some(Ordering::Greater),
            }),
        ]
    );
    Ok(())
}

#[test]
fn permanent_rejection_blocks_siblings_until_a_fresh_authorized_batch() -> Result<(), Error> {
    let access = Access {
        owned_target: Some(Target::Section {
            notebook: [1; 16],
            section: [2; 16],
        }),
        ..owner()
    };
    let mut ledger = Ledger::new(access.scope)?;
    let raw = json!({
        "targetMode": "section",
        "targetNotebookId": uuid_text([1; 16]),
        "targetSectionId": uuid_text([2; 16]),
        "items": [note("work", "a"), note("work", "a")]
    })
    .to_string();
    let raw = raw.as_bytes();
    let mut run = Recovery::stage(&mut ledger, &access, [3; 16], Origin::PrivateOriginal, raw)?;
    let first = run.plan(&access)?.items[0].cursor;
    run.begin(&access, first)?;
    let rejection = WriteFailure::Rejected(NotesError::PreconditionFailed);
    run.finish(&access, first, Err(rejection))?;
    let blocked = run.plan(&access)?;
    assert_eq!(
        statuses(&blocked),
        [Status::Failed(Failure::Write(rejection)); 2]
    );
    assert_eq!(blocked.resume_cursor(), None);
    for item in blocked.items {
        assert_eq!(run.begin(&access, item.cursor), Err(Error::NotPending));
    }

    let mut fresh = Recovery::stage(&mut ledger, &access, [4; 16], Origin::PrivateOriginal, raw)?;
    let cursor = fresh
        .plan(&access)?
        .resume_cursor()
        .expect("no page was committed");
    assert_eq!(cursor.source_digest, first.source_digest);
    assert_eq!(cursor.ordinal, first.ordinal);
    assert_eq!(fresh.begin(&access, first), Err(Error::NotPending));
    fresh.begin(&access, cursor)?;
    let revoked = Access {
        private_originals: &[],
        shared_copies: &[("work", "a")],
        ..access
    };
    assert_eq!(
        fresh.finish(&revoked, cursor, Ok([5; 16])),
        Err(Error::Denied)
    );
    assert_eq!(
        fresh.plan(&access)?.items[0].status,
        Status::AwaitingConfirmation
    );
    fresh.finish(&access, cursor, Ok([5; 16]))?;
    assert_eq!(
        statuses(&fresh.plan(&access)?),
        [Status::Imported([5; 16]), Status::Duplicate]
    );
    let shared = Recovery::stage(&mut ledger, &revoked, [6; 16], Origin::SharedCopy, raw)?;
    assert_eq!(shared.plan(&revoked), Err(Error::Denied));
    Ok(())
}
