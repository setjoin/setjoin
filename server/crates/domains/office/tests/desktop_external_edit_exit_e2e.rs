//! P04 uses a reducer-issued launch. P05 models trusted channel observations
//! without starting an editor or activating a provider.

#[path = "support/xlsx.rs"]
pub mod xlsx_fixture;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use setjoin_conformance::{
    fixture,
    harness::{request_tx, BoxError, Db},
};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, NodeId, SpaceId, VersionId};
use setjoin_office::{
    callback_allowed,
    desktop_handoff::{
        self as desktop,
        return_plan::{ConfirmationError, ReturnPlan},
        Classification, Destination, LocalFile, OfficeFamily,
    },
    external_editor::{
        channel::{
            Blocker, Channel, Denial, Health, Live, Qualification, Revision, Scope, Session,
        },
        Access, Action, Binding, Callback, Disposition, Environment, Observation, Refusal,
    },
    projection, token_hash, token_hash_bytes,
    xlsx_handoff::{Edit, Request, CONTENT_TYPE},
};
use setjoin_pg::{CommandOutcome, Rejection};
use setjoin_spreadsheet::{CellAddr, CellValue, Workbook};

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

#[tokio::test]
async fn fencing_a_launch_preserves_the_verified_desktop_edit() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("office.desktop_external_edit_exit") else {
        return Ok(());
    };
    let mut client = db.connect().await?;
    let owner = fixture::account(&client, "desktop-exit").await?;
    let provider = format!("desktop-exit-{}", owner.user);
    let source = Workbook::with_sheet_name(&format!("Sheet{}", owner.user))?.to_bytes()?;
    let sha = token_hash_bytes(&source);

    // Keep teardown outside the task so a failed assertion also releases the fixture.
    let result = tokio::spawn(desktop_exit(
        db,
        owner.user,
        owner.domain,
        provider.clone(),
        source,
    ))
    .await;
    {
        let tx = client.transaction().await?;
        for sql in [
            "DELETE FROM office_save_receipts WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)",
            "DELETE FROM office_editor_sessions WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)",
            "UPDATE drive_files SET head_version_id=NULL WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)",
            "UPDATE drive_file_branches SET head_version_id=NULL WHERE file_node_id IN (SELECT id FROM drive_nodes WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1))",
            "UPDATE drive_file_versions SET parent_version_id=NULL, conflict_of=NULL WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)",
            "DELETE FROM drive_file_versions WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)",
        ] {
            tx.execute(sql, &[&owner.user]).await?;
        }
        tx.commit().await?;
    }
    xlsx_fixture::cleanup(&mut client, owner.user, &provider, vec![sha]).await?;
    fixture::remove(&client, &owner).await?;
    result?
}

struct Selection {
    space: i64,
    node: i64,
    base: i64,
    session: String,
    nonce: String,
}

async fn seed(
    client: &mut tokio_postgres::Client,
    owner: i64,
    provider: &str,
    source: &[u8],
) -> Result<Selection, BoxError> {
    use xlsx_fixture::{run, ADMIN, BASE, CHUNK, FILE, LAUNCH, PROVIDER, SESSION, SPACE};

    let sha = token_hash_bytes(source);
    let tx = client.transaction().await?;
    run(&tx, &ADMIN, &[&owner]).await?;
    let space: i64 = run(&tx, &SPACE, &[&owner]).await?[0].get(0);
    let node: i64 = run(&tx, &FILE, &[&owner, &space]).await?[0].get(0);
    run(&tx, &CHUNK, &[&owner, &space, &sha, &(source.len() as i32)]).await?;
    let base: i64 = run(
        &tx,
        &BASE,
        &[&owner, &node, &sha, &(source.len() as i64), &CONTENT_TYPE],
    )
    .await?[0]
        .get(0);
    run(&tx, &PROVIDER, &[&provider]).await?;
    let session: String =
        run(&tx, &SESSION, &[&space, &node, &base, &provider, &owner]).await?[0].get(0);
    let nonce = token_hash(&session);
    run(&tx, &LAUNCH, &[&session, &owner, &token_hash(&nonce)]).await?;
    tx.commit().await?;
    Ok(Selection {
        space,
        node,
        base,
        session,
        nonce,
    })
}

async fn desktop_exit(
    db: Db,
    owner: i64,
    tenant_id: i64,
    provider: String,
    source: Vec<u8>,
) -> Result<(), BoxError> {
    use xlsx_fixture::{run, FENCE, STATE};

    let mut client = db.connect().await?;
    let factory = request_tx(db.app_dsn(), 4)?;
    let Selection {
        space,
        node,
        base,
        session,
        nonce,
    } = seed(&mut client, owner, &provider, &source).await?;
    let before: String = run(&client, &STATE, &[&node, &owner]).await?[0].get(0);
    let launch = projection(&factory, node, &nonce).await.unwrap();
    assert!(callback_allowed(&factory, &launch, &nonce).await.unwrap());
    let binding = desktop::Binding {
        tenant_id,
        actor: ActorId::new(owner).unwrap(),
        space: SpaceId::new(space).unwrap(),
        node: NodeId::new(node).unwrap(),
        base: VersionId::new(base).unwrap(),
        app: desktop::App::MicrosoftOffice,
        family: OfficeFamily::Sheet,
        lock_sha256: Digest([3; 32]),
    };
    let mut live = desktop::Live {
        tenant_id,
        launch: &launch,
        grant: Some(binding),
        lock_expires_at: at(60),
        head: desktop::VersionScope {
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
    for destination in [Destination::External, Destination::Uncontrolled] {
        let copy = LocalFile {
            destination,
            ..original
        };
        assert_eq!(
            desktop::admit(&live, &copy, at(1)).err(),
            Some(desktop::Refusal::RestrictedPath)
        );
    }
    let handoff = desktop::admit(&live, &original, at(1)).unwrap();
    let evidence = handoff.open_evidence();
    assert_eq!(evidence.version, live.head);
    assert_eq!(evidence.source_sha256, original.sha256);
    assert_eq!(evidence.local_sha256, original.sha256);
    assert!(matches!(
        handoff.plan_return(&live, &original, at(2)),
        ReturnPlan::Unchanged(_)
    ));

    let user = factory
        .mint_capability_user(binding.actor, "", "")
        .await
        .unwrap();
    let prepared = {
        let mut workbook = Edit::open(&launch, base, &source).unwrap();
        workbook
            .set_value(0, CellAddr::from_a1("A1")?, CellValue::Number(17.0))
            .unwrap();
        workbook.prepare().unwrap()
    };
    let edited = LocalFile {
        bytes: prepared.bytes(),
        sha256: &token_hash_bytes(prepared.bytes()),
        ..original
    };
    let ReturnPlan::Append(candidate) = handoff.plan_return(&live, &edited, at(3)) else {
        panic!("expected an append candidate for the edited workbook")
    };
    assert_eq!(candidate.bytes(), prepared.bytes());
    assert_eq!(
        candidate.confirm(None),
        Err(ConfirmationError::UnknownOutcome)
    );
    let moved = LocalFile {
        destination: Destination::External,
        ..edited
    };
    assert!(matches!(
        handoff.plan_return(&live, &moved, at(4)),
        ReturnPlan::Preserve(desktop::Refusal::RestrictedPath, receipt)
            if &receipt == candidate.receipt()
    ));

    // The owner still has Drive access, but the original launch has lost its fence.
    run(&client, &FENCE, &[&owner, &session]).await?;
    let allowed = callback_allowed(&factory, &launch, &nonce).await.unwrap();
    assert!(!allowed);
    live.grant = allowed.then_some(binding);
    let ReturnPlan::Preserve(desktop::Refusal::GrantDenied, receipt) =
        handoff.plan_return(&live, &edited, at(5))
    else {
        panic!("a fenced launch must preserve the local copy")
    };
    assert_eq!(&receipt, candidate.receipt());
    assert_eq!(receipt.returned_sha256.as_deref(), Some(edited.sha256));
    assert_eq!(receipt.head, live.head);

    // A save already prepared before fencing must fail before storage promotion.
    let request = Request {
        token: &nonce,
        operation_key: "desktop-exit",
        operation: [5; 16],
        lock: None,
    };
    let outcome = prepared
        .save(&factory, &user, request, |_, _| async {
            panic!("fenced edit reached storage")
        })
        .await;
    match outcome {
        CommandOutcome::RolledBack(Rejection::Statement(error)) => {
            assert_eq!(error.sqlstate.as_deref(), Some("BZ324"));
        }
        other => panic!("expected a fenced save, got {other:?}"),
    }
    let after: String = run(&client, &STATE, &[&node, &owner]).await?[0].get(0);
    assert_eq!(after, before);
    Ok(())
}

const LOCK: &[u8] = b"fixture-edit";

fn ready_writer() -> (Channel<'static>, Live<'static>) {
    let revision = Revision {
        tenant_id: 7,
        provider: "sheet-editor",
        generation: Generation(4),
        config_sha256: Digest([1; 32]),
    };
    let channel = Channel {
        revision,
        admin_enabled: true,
        draining: false,
        active_qualification_id: Some([2; 16]),
        qualification: Some(Qualification {
            environment: Environment::Production,
            id: [2; 16],
            revision: Revision {
                generation: Generation(3),
                ..revision
            },
            issued_at: at(0),
            expires_at: at(40),
        }),
        health: Some(Health {
            revision,
            observed_at: at(1),
            expires_at: at(30),
            healthy_and_available: true,
        }),
    };
    let live = Live {
        now: at(2),
        scope: Scope {
            tenant_id: revision.tenant_id,
            account: MailboxId::new(8).unwrap(),
            launch_id: [3; 16],
            fence: Generation(5),
        },
        binding: Binding {
            provider: revision.provider,
            generation: revision.generation,
            actor: ActorId::new(9).unwrap(),
            space: SpaceId::new(10).unwrap(),
            node: NodeId::new(11).unwrap(),
            version: VersionId::new(12).unwrap(),
            lock_id: [4; 16],
            lock_sha256: Digest::from_hex(&token_hash_bytes(LOCK)).unwrap(),
            lock_expires_at: at(60),
            save_as_allowed: true,
            max_bytes: 4096,
        },
        expires_at: at(50),
        access: Access::Write,
    };
    (channel, live)
}

fn observe(live: Live<'_>, action: Action, size: u64) -> Observation<'_> {
    Observation {
        at: live.now,
        head: live.binding.version,
        measured_size: size,
        callback: Callback {
            action,
            binding: live.binding,
            lock: LOCK,
            size,
        },
    }
}

#[test]
fn draining_allows_only_one_original_save_and_a_size_matched_close() {
    let (ready, mut live) = ready_writer();
    let open = observe(live, Action::Open, 512);
    let mut session = Session::open(&ready, live, &open).unwrap();
    let drain = Channel {
        draining: true,
        ..ready
    };
    assert_eq!(
        Session::open(&drain, live, &open).err(),
        Some(Denial::Provider(Blocker::Draining))
    );
    let copy = observe(live, Action::SaveAs, 768);
    assert_eq!(live.binding.verify_callback(&copy), Ok(()));
    assert_eq!(
        session.verify_callback(&drain, live, &copy),
        Err(Denial::AccessDenied)
    );

    live.now = at(3);
    let mut save = observe(live, Action::Save, 768);
    save.head = VersionId::new(13).unwrap();
    assert_eq!(
        session.verify_callback(&ready, live, &save),
        Err(Denial::Callback(Refusal::StaleVersion))
    );
    save.head = live.binding.version;
    save.callback.lock = b"replacement";
    assert_eq!(
        session.verify_callback(&ready, live, &save),
        Err(Denial::Callback(Refusal::LockDigestMismatch))
    );
    save.callback.lock = LOCK;
    assert_eq!(
        session.verify_callback(&ready, live, &save),
        Ok(Disposition::FlushAndClose)
    );
    assert_eq!(
        session.verify_callback(&ready, live, &save),
        Err(Denial::Callback(Refusal::CallbackOrder))
    );

    live.now = at(4);
    let old_size = observe(live, Action::Close, 512);
    assert_eq!(
        session.verify_callback(&ready, live, &old_size),
        Err(Denial::Callback(Refusal::SizeMismatch))
    );
    let close = observe(live, Action::Close, 768);
    assert_eq!(
        session.verify_callback(&ready, live, &close),
        Ok(Disposition::Evict)
    );
    assert_eq!(
        session.verify_callback(&ready, live, &close),
        Err(Denial::AccessDenied)
    );
}

#[test]
fn loss_of_access_overrides_flush_even_after_provider_recovery() {
    let (ready, writer) = ready_writer();
    let mut withdrawn = ready;
    withdrawn.qualification = None;
    withdrawn.active_qualification_id = None;
    let open = observe(writer, Action::Open, 512);
    assert_eq!(
        Session::open(&withdrawn, writer, &open).err(),
        Some(Denial::Provider(Blocker::Unqualified))
    );
    for (access, exit) in [
        (Access::ReadOnly, Disposition::ForceReadOnly),
        (Access::Revoked, Disposition::Evict),
    ] {
        let mut session = Session::open(&ready, writer, &open).unwrap();
        assert_eq!(
            session.review(&withdrawn, writer),
            Disposition::FlushAndClose
        );
        let lost = Live {
            now: at(3),
            access,
            ..writer
        };
        let save = observe(lost, Action::Save, 768);
        assert_eq!(
            session.verify_callback(&withdrawn, lost, &save),
            Err(Denial::AccessDenied)
        );

        let restored = Live {
            now: at(4),
            ..writer
        };
        assert_eq!(session.review(&ready, restored), exit);
        let retry = observe(restored, Action::Save, 768);
        assert_eq!(
            session.verify_callback(&ready, restored, &retry),
            Err(Denial::AccessDenied)
        );
        let close = observe(restored, Action::Close, 512);
        let result = session.verify_callback(&ready, restored, &close);
        if access == Access::ReadOnly {
            assert_eq!(result, Ok(Disposition::Evict));
        } else {
            assert_eq!(result, Err(Denial::AccessDenied));
        }
    }
}

#[test]
fn replacing_expired_evidence_admits_a_new_launch_but_evicts_the_old_one() {
    let (mut channel, mut live) = ready_writer();
    let open = observe(live, Action::Open, 512);
    let mut old = Session::open(&channel, live, &open).unwrap();
    live.now = at(30);
    assert_eq!(channel.admission(live.now), Err(Blocker::Unhealthy));
    assert_eq!(old.review(&channel, live), Disposition::FlushAndClose);

    live.now = at(40);
    assert_eq!(channel.admission(live.now), Err(Blocker::Unqualified));
    let qualification = channel.qualification.as_mut().unwrap();
    qualification.id = [6; 16];
    qualification.issued_at = live.now;
    qualification.expires_at = at(80);
    channel.active_qualification_id = Some(qualification.id);
    // The last health sample predates this qualification.
    assert_eq!(channel.admission(live.now), Err(Blocker::InvalidEvidence));
    let health = channel.health.as_mut().unwrap();
    health.observed_at = live.now;
    health.expires_at = at(70);
    assert_eq!(channel.admission(live.now), Ok(()));
    let pending = observe(live, Action::Save, 768);
    assert_eq!(
        old.verify_callback(&channel, live, &pending),
        Err(Denial::AccessDenied)
    );
    assert_eq!(old.review(&channel, live), Disposition::Evict);

    live.scope.launch_id = [7; 16];
    let mut fresh = Session::open(&channel, live, &observe(live, Action::Open, 512)).unwrap();
    let save = observe(live, Action::Save, 768);
    assert_eq!(
        fresh.verify_callback(&channel, live, &save),
        Ok(Disposition::Continue)
    );
    live.scope.fence = Generation(6);
    let close = observe(live, Action::Close, 768);
    assert_eq!(
        fresh.verify_callback(&channel, live, &close),
        Err(Denial::AccessDenied)
    );
    assert_eq!(fresh.review(&channel, live), Disposition::Evict);
}
