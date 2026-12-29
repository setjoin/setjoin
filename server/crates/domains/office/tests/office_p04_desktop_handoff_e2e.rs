//! P04 (#1062) with a reducer-issued launch, a real WOPI lock and a Drive
//! commit. The workbook engine stands in for the installed desktop editor.

#[path = "support/xlsx.rs"]
pub mod xlsx_fixture;

use std::{
    sync::{Arc, OnceLock},
    time::{Duration, UNIX_EPOCH},
};

use serde_json::Value;
use setjoin_conformance::{
    fixture,
    harness::{request_tx, BoxError, Db},
};
use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_office::{
    desktop_handoff::{
        admit,
        return_plan::{Candidate, ConfirmationError, ReturnPlan, SavedVersion},
        App, Binding, Classification, Destination, Handoff, Live, LocalFile, OfficeFamily,
        OpenEvidence, Refusal, VersionScope,
    },
    lock, projection, token_hash, token_hash_bytes,
    xlsx_handoff::{Edit, Request, CONTENT_TYPE},
    Launch,
};
use setjoin_pg::{CommandOutcome, Rejection};
use setjoin_spreadsheet::{CellAddr, CellValue, Workbook};
use tokio_postgres::Client;
use xlsx_fixture::{run, STATE, VERSION};

#[tokio::test]
async fn desktop_edit_requires_its_launch_lock_and_drive_child() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("office.p04_desktop_handoff") else {
        return Ok(());
    };
    let mut client = db.connect().await?;
    let owner = fixture::account(&client, "desktop").await?;
    let provider = format!("p04-{}", owner.user);
    let source = Workbook::with_sheet_name(&format!("Budget{}", owner.user))?.to_bytes()?;
    let mut hashes = vec![token_hash_bytes(&source)];
    let stored = Arc::new(OnceLock::new());

    // Retain the fixture handles for cleanup even if an assertion panics.
    let result = tokio::spawn(round_trip(
        db,
        owner.user,
        provider.clone(),
        source,
        stored.clone(),
    ))
    .await;
    if let Some(bytes) = stored.get() {
        hashes.push(token_hash_bytes(bytes));
    }
    // Version protection looks up the node during deletion. Cascade from
    // drive_files while that node is still present, before shared teardown.
    let tx = client.transaction().await?;
    for contract in [xlsx_fixture::DROP_RECEIPTS, xlsx_fixture::DROP_SESSIONS] {
        run(&tx, &contract, &[&owner.user]).await?;
    }
    tx.execute(
        "DELETE FROM drive_files f USING drive_spaces s
         WHERE f.space_id = s.id AND s.owner_user_id = $1",
        &[&owner.user],
    )
    .await?;
    tx.commit().await?;
    xlsx_fixture::cleanup(&mut client, owner.user, &provider, hashes).await?;
    fixture::remove(&client, &owner).await?;
    result?
}

struct Selection {
    space: i64,
    node: i64,
    base: i64,
    first: String,
    second: String,
}

async fn seed(
    client: &mut Client,
    owner: i64,
    provider: &str,
    source: &[u8],
) -> Result<Selection, BoxError> {
    use xlsx_fixture::{ADMIN, BASE, CHUNK, FILE, LAUNCH, PROVIDER, SESSION, SPACE};

    let tx = client.transaction().await?;
    run(&tx, &ADMIN, &[&owner]).await?;
    let space: i64 = run(&tx, &SPACE, &[&owner]).await?[0].get(0);
    let node: i64 = run(&tx, &FILE, &[&owner, &space]).await?[0].get(0);
    let sha = token_hash_bytes(source);
    run(&tx, &CHUNK, &[&owner, &space, &sha, &(source.len() as i32)]).await?;
    let base = run(
        &tx,
        &BASE,
        &[&owner, &node, &sha, &(source.len() as i64), &CONTENT_TYPE],
    )
    .await?[0]
        .get::<_, i64>(0);
    run(&tx, &PROVIDER, &[&provider]).await?;
    let session: String =
        run(&tx, &SESSION, &[&space, &node, &base, &provider, &owner]).await?[0].get(0);
    let first = token_hash(&session);
    let second = token_hash(&format!("{session}-second"));
    for nonce in [&first, &second] {
        run(&tx, &LAUNCH, &[&session, &owner, &token_hash(nonce)]).await?;
    }
    tx.commit().await?;
    Ok(Selection {
        space,
        node,
        base,
        first,
        second,
    })
}

async fn state(client: &Client, owner: i64, node: i64) -> Result<Value, BoxError> {
    let rows = run(client, &STATE, &[&node, &owner]).await?;
    Ok(serde_json::from_str(rows[0].get(0))?)
}

fn open<'a>(live: &Live<'a>, file: &LocalFile<'_>) -> Handoff<'a> {
    for destination in [Destination::External, Destination::Uncontrolled] {
        let copy = LocalFile {
            destination,
            ..*file
        };
        assert_eq!(
            admit(live, &copy, UNIX_EPOCH).err(),
            Some(Refusal::RestrictedPath)
        );
    }
    let mut altered = file.bytes.to_vec();
    altered[0] ^= 1;
    let copy = LocalFile {
        bytes: &altered,
        ..*file
    };
    assert_eq!(
        admit(live, &copy, UNIX_EPOCH).err(),
        Some(Refusal::ContentMismatch)
    );

    let pin = admit(live, file, UNIX_EPOCH).unwrap();
    assert_eq!(
        pin.open_evidence(),
        OpenEvidence {
            version: live.head,
            app: App::MicrosoftOffice,
            family: OfficeFamily::Sheet,
            source_sha256: file.sha256,
            local_sha256: file.sha256,
        }
    );
    assert!(matches!(
        pin.plan_return(live, file, UNIX_EPOCH),
        ReturnPlan::Unchanged(receipt) if receipt.returned_sha256.as_deref() == Some(file.sha256)
    ));
    pin
}

fn check_return<'a>(
    pin: &Handoff<'_>,
    live: &Live<'_>,
    other: &Launch,
    original: &LocalFile<'_>,
    returned: &LocalFile<'a>,
) -> Candidate<'a> {
    let now = UNIX_EPOCH + Duration::from_secs(30);
    assert_ne!(returned.sha256, original.sha256);
    let ReturnPlan::Append(candidate) = pin.plan_return(live, returned, now) else {
        panic!("expected the edited workbook to qualify for append")
    };
    assert_eq!(candidate.bytes(), returned.bytes);
    let receipt = candidate.receipt();
    assert_eq!(receipt.binding, original.binding);
    assert_eq!(receipt.head, live.head);
    assert_eq!(receipt.source_sha256, original.sha256);
    assert_eq!(receipt.local_sha256, original.sha256);
    assert_eq!(receipt.returned_sha256.as_deref(), Some(returned.sha256));
    assert_eq!(
        candidate.confirm(None),
        Err(ConfirmationError::UnknownOutcome)
    );

    // Both launches can open the same source, but only the first owns this pin.
    assert_ne!(other["launchId"], live.launch["launchId"]);
    assert_eq!(other["sessionId"], live.launch["sessionId"]);
    let replacement = Live {
        launch: other,
        ..*live
    };
    assert!(admit(&replacement, original, now).is_ok());
    assert!(matches!(
        pin.plan_return(&replacement, returned, now),
        ReturnPlan::Preserve(Refusal::GrantDenied, evidence) if &evidence == receipt
    ));

    // Even a matching fresh grant and mirror cannot replace the pinned editor or lock.
    let binding = original.binding;
    for (changed, reason) in [
        (
            Binding {
                app: App::LibreOffice,
                ..binding
            },
            Refusal::WrongApp,
        ),
        (
            Binding {
                lock_sha256: Digest([5; 32]),
                ..binding
            },
            Refusal::LockMismatch,
        ),
    ] {
        let renewed = Live {
            grant: Some(changed),
            ..*live
        };
        let copy = LocalFile {
            binding: changed,
            ..*returned
        };
        assert!(matches!(
            pin.plan_return(&renewed, &copy, now),
            ReturnPlan::Preserve(actual, evidence) if actual == reason && &evidence == receipt
        ));
    }
    let stale_digest = LocalFile {
        sha256: original.sha256,
        ..*returned
    };
    assert!(matches!(
        pin.plan_return(live, &stale_digest, now),
        ReturnPlan::Preserve(Refusal::ContentMismatch, evidence) if &evidence == receipt
    ));
    assert!(matches!(
        pin.plan_return(live, returned, live.lock_expires_at),
        ReturnPlan::Preserve(Refusal::ExpiredLock, evidence) if &evidence == receipt
    ));
    candidate
}

fn check_confirmation(candidate: &Candidate<'_>, saved: SavedVersion<'_>) {
    let receipt = candidate.receipt();
    for (evidence, error) in [
        (
            SavedVersion {
                version: VersionScope {
                    tenant_id: saved.version.tenant_id + 1,
                    ..saved.version
                },
                ..saved
            },
            ConfirmationError::WrongScope,
        ),
        (
            SavedVersion {
                parent: saved.version.version_id,
                ..saved
            },
            ConfirmationError::WrongVersion,
        ),
        (
            SavedVersion {
                sha256: &receipt.source_sha256,
                ..saved
            },
            ConfirmationError::ContentMismatch,
        ),
        (
            SavedVersion {
                size: saved.size + 1,
                ..saved
            },
            ConfirmationError::ContentMismatch,
        ),
    ] {
        assert_eq!(candidate.confirm(Some(evidence)), Err(error));
    }
    assert_eq!(candidate.confirm(Some(saved)), Ok(saved.version));
}

async fn round_trip(
    db: Db,
    owner: i64,
    provider: String,
    source: Vec<u8>,
    stored: Arc<OnceLock<Vec<u8>>>,
) -> Result<(), BoxError> {
    let mut client = db.connect().await?;
    let factory = request_tx(db.app_dsn(), 4)?;
    let Selection {
        space,
        node,
        base,
        first,
        second,
    } = seed(&mut client, owner, &provider, &source).await?;
    let launch = projection(&factory, node, &first).await.unwrap();
    let actor = launch.actor_user_id().unwrap();
    assert_eq!(actor.get(), owner);
    let user = factory.mint_capability_user(actor, "", "").await.unwrap();
    let tenant_id = user.domain_id().unwrap();
    let mut held = token_hash(&format!("{}-desktop", launch["launchId"]));
    held.push_str(&"📝".repeat(4096 - held.len()));
    let outcome = lock(
        &factory, &user, &launch, &first, "LOCK", &held, None, [1; 16],
    )
    .await;
    let CommandOutcome::Committed(reply) = outcome else {
        panic!("desktop lock failed")
    };
    assert_eq!(reply["ok"], true);
    assert_eq!(reply["sessionId"], launch["sessionId"]);

    let before = state(&client, owner, node).await?;
    assert_eq!(before["head"], base);
    let binding = Binding {
        tenant_id,
        actor,
        space: SpaceId::new(space).unwrap(),
        node: NodeId::new(node).unwrap(),
        base: VersionId::new(base).unwrap(),
        app: App::MicrosoftOffice,
        family: OfficeFamily::Sheet,
        lock_sha256: Digest::from_hex(&token_hash(&held)).unwrap(),
    };
    let live = Live {
        tenant_id,
        launch: &launch,
        grant: Some(binding),
        lock_expires_at: UNIX_EPOCH + Duration::from_secs(1800),
        head: VersionScope {
            tenant_id,
            space_id: binding.space,
            file_id: binding.node,
            version_id: binding.base,
        },
        online_edits: false,
        classification: Classification::UnclassifiedRestricted,
    };
    let original = LocalFile {
        binding,
        name: "p10.xlsx",
        destination: Destination::Controlled,
        sha256: &token_hash_bytes(&source),
        bytes: &source,
    };
    let pin = open(&live, &original);
    let cell = CellAddr::from_a1("A1")?;
    let mut edit = Edit::open(&launch, base, &source).unwrap();
    edit.set_value(0, cell, CellValue::Number(42.0)).unwrap();
    let prepared = edit.prepare().unwrap();
    let returned = LocalFile {
        sha256: &token_hash_bytes(prepared.bytes()),
        bytes: prepared.bytes(),
        ..original
    };
    let current = projection(&factory, node, &first).await.unwrap();
    let live = Live {
        launch: &current,
        ..live
    };
    let other = projection(&factory, node, &second).await.unwrap();
    let candidate = check_return(&pin, &live, &other, &original, &returned);

    // A verified candidate alone cannot satisfy the reducer's lock check.
    let request = Request {
        token: &first,
        operation_key: "p04-return",
        operation: [2; 16],
        lock: None,
    };
    let locked = Request {
        lock: Some(&held),
        operation: [3; 16],
        ..request
    };
    let denied = prepared
        .save(&factory, &user, request, |_, _| async {
            panic!("unlocked save reached storage")
        })
        .await;
    assert!(matches!(
        denied,
        CommandOutcome::RolledBack(Rejection::Statement(error))
            if error.sqlstate.as_deref() == Some("BZ325")
    ));
    assert_eq!(state(&client, owner, node).await?, before);

    let store = &stored;
    let outcome = prepared
        .save(&factory, &user, locked, |path, bytes| async move {
            assert_eq!(path, format!("drive/g/{}", token_hash_bytes(bytes)));
            assert!(store.set(bytes.to_vec()).is_ok());
            Ok(())
        })
        .await;
    let saved = match outcome {
        CommandOutcome::Committed(saved) => saved,
        other => panic!("locked save failed: {other:?}"),
    };
    assert!(!saved.conflict && !saved.replayed);
    let after = state(&client, owner, node).await?;
    assert_eq!(after["versions"], 2);
    assert_eq!(after["receipts"], 1);
    assert_eq!(after["branches"], 0);
    assert_eq!(after["head"], saved.version_id);
    let child = VersionScope {
        version_id: VersionId::new(after["head"].as_i64().unwrap()).unwrap(),
        ..live.head
    };
    let rows = run(&client, &VERSION, &[&node, &owner, &saved.version_id]).await?;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    check_confirmation(
        &candidate,
        SavedVersion {
            actor: ActorId::new(row.get(4)).unwrap(),
            parent: VersionId::new(row.get(5)).unwrap(),
            version: child,
            size: u64::try_from(row.get::<_, i64>(1))?,
            sha256: row.get(0),
        },
    );

    let fresh = projection(&factory, node, &first).await.unwrap();
    let bytes = stored.get().expect("missing promoted workbook");
    assert_eq!(bytes.as_slice(), candidate.bytes());
    assert_eq!(fresh["manifest"][0]["storageRef"], row.get::<_, &str>(3));
    let reopened = Edit::open(&fresh, saved.version_id, bytes).unwrap();
    assert_eq!(
        reopened.workbook().cell(0, cell).unwrap().value,
        CellValue::Number(42.0)
    );

    let advanced = Live {
        launch: &fresh,
        head: child,
        ..live
    };
    assert!(matches!(
        pin.plan_return(&advanced, &returned, UNIX_EPOCH + Duration::from_secs(60)),
        ReturnPlan::Preserve(Refusal::StaleVersion, evidence)
            if evidence.head == child && evidence.binding == binding
                && evidence.returned_sha256.as_deref() == Some(returned.sha256)
    ));
    Ok(())
}
