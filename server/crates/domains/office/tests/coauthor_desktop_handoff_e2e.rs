//! Coauthor and desktop edits still need a current Drive grant and base.
//! Only the desktop admission case needs PostgreSQL to issue a sealed Launch.

mod support;
#[path = "support/xlsx.rs"]
pub mod xlsx_fixture;

use std::time::{Duration, UNIX_EPOCH};

use setjoin_conformance::{
    fixture,
    harness::{request_tx, BoxError, Db},
};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, NodeId, SpaceId, VersionId};
use setjoin_office::{
    callback_allowed,
    coauthor::{Access, Change, DocumentId, Error, Grant, Owner, ParagraphId},
    desktop_handoff::{self as desktop, return_plan::ReturnPlan, Binding, LocalFile, OfficeFamily},
    docx_coedit_session::{DocxCoeditSession, ElementFamily, Exit},
    docx_drive_handoff_guard as docx, projection, token_hash, token_hash_bytes,
    xlsx_drive_handoff_guard as xlsx,
    xlsx_handoff::{Edit, Request, CONTENT_TYPE},
};
use setjoin_office_docx::Document;
use setjoin_pg::{CommandOutcome, Rejection};
use setjoin_spreadsheet::{CellAddr, CellValue, Workbook};

const TITLE: ParagraphId = ParagraphId(1);

fn version(id: i64) -> VersionId {
    VersionId::new(id).unwrap()
}

fn document() -> DocumentId {
    DocumentId {
        account_id: MailboxId::new(11).unwrap(),
        space_id: SpaceId::new(12).unwrap(),
        node_id: NodeId::new(13).unwrap(),
        epoch: Generation(14),
    }
}

fn access(actor: i64, grant_id: u64) -> Access {
    let user_id = ActorId::new(actor).unwrap();
    Access {
        active: Owner {
            user_id,
            account_id: document().account_id,
        },
        grant: Some(Grant {
            user_id,
            document: document(),
            grant_id,
            expires_at: UNIX_EPOCH + Duration::from_secs(60),
        }),
        now: UNIX_EPOCH,
    }
}

fn coedit(doc: &Document) -> DocxCoeditSession {
    let title = doc.paragraphs().unwrap()[0].text();
    DocxCoeditSession::new(
        document(),
        [(TITLE, (ElementFamily::Paragraph, title))].into(),
    )
    .unwrap()
}

fn export_after_reconnect(source: &[u8]) -> Vec<u8> {
    let mut doc = Document::open(source).unwrap();
    let mut room = coedit(&doc);
    let writer = access(20, 1);
    let peer = access(21, 2);
    let old = room.join(writer).unwrap();
    let other = room.join(peer).unwrap();
    let observed = room.read(old, writer, TITLE).unwrap().base;
    let competing = room.read(other, peer, TITLE).unwrap().base;
    room.queue(observed, writer, Change::Replace("approved".into()))
        .unwrap();
    room.disconnect(old, writer).unwrap();
    let (current, replay) = room
        .reconnect(old, |id| {
            assert_eq!(id, document());
            writer
        })
        .unwrap();
    assert_ne!(current, old);
    assert_eq!(replay.applied, 1);
    assert!(replay.conflicts.is_empty());
    assert_eq!(
        room.queue(observed, writer, Change::Delete),
        Err(Error::SessionSuperseded)
    );
    room.queue(competing, peer, Change::Delete).unwrap();
    let lost = room.flush(other, peer).unwrap();
    assert_eq!(lost.applied, 0);
    assert_eq!(lost.conflicts.len(), 1);
    assert_eq!(lost.conflicts[0].confirmed.author, old);
    assert_eq!(lost.conflicts[0].proposed.author, other);
    let Exit::RecoveryRequired(recovery) = room.safe_exit(other, peer).unwrap() else {
        panic!("the losing deletion must remain recoverable")
    };
    assert!(recovery.confirmed.is_empty());
    assert!(recovery.conflicted.as_slice() == std::slice::from_ref(&lost.conflicts[0].proposed));
    let Exit::Clean { confirmed } = room.safe_exit(current, writer).unwrap() else {
        panic!("the replayed edit should be confirmed")
    };
    let [revision] = confirmed.as_slice() else {
        panic!("expected exactly one published edit")
    };
    assert_eq!((revision.author, revision.paragraph), (old, TITLE));
    let Change::Replace(text) = &revision.change else {
        panic!("the conflicting deletion must not reach the exporter")
    };
    doc.set_paragraph_text(0, text).unwrap();
    doc.save().unwrap()
}

#[test]
fn reconnected_author_exports_only_confirmed_text_and_advances_the_docx_base_once() {
    let source = support::package(support::BODY, None);
    let bytes = export_after_reconnect(&source);
    let base = docx::VersionScope {
        tenant_id: 7,
        space_id: document().space_id,
        file_id: document().node_id,
        version_id: version(30),
    };
    let drive = || docx::DriveHead {
        current: base,
        file_name: "proposal.docx",
    };
    let edit = docx::Handoff {
        base,
        grant_epoch: 8,
        mime: support::MIME,
        sha256: &token_hash_bytes(&bytes),
        byte_length: bytes.len() as u64,
        bytes: &bytes,
        review_metadata_retained: true,
    };
    // A clean room exit confers no right to save after a grant change.
    for live in [None, Some(9)] {
        let mut head = drive();
        assert_eq!(
            head.validate_and_advance(&edit, live, version(35)),
            Err(docx::Refusal::GrantDenied)
        );
        assert_eq!(head.current, base);
    }
    let mut head = drive();
    let child = docx::VersionScope {
        version_id: version(35),
        ..base
    };
    assert_eq!(
        head.validate_and_advance(&edit, Some(8), version(35)),
        Ok(child)
    );
    assert_eq!(
        head.validate_and_advance(&edit, Some(8), version(36)),
        Err(docx::Refusal::BaseVersionConflict)
    );
    assert_eq!(head.current, child);
    assert_eq!(edit.base, base);
    let reopened = Document::open(edit.bytes).unwrap();
    let paragraphs = reopened.paragraphs().unwrap();
    assert_eq!(paragraphs[0].text(), "approved");
    assert_eq!(paragraphs[1].text(), "untouched");
    let original = Document::open(&source).unwrap();
    assert_eq!(original.paragraphs().unwrap()[0].text(), "original");
}

#[test]
fn expired_or_revoked_lease_cannot_replay_a_draft_or_evict_a_replacement() {
    let doc = Document::open(&support::package(support::BODY, None)).unwrap();
    let writer = access(20, 1);
    let grant = writer.grant.unwrap();
    for denied in [
        Access {
            grant: None,
            ..writer
        },
        Access {
            now: grant.expires_at,
            ..writer
        },
    ] {
        let mut room = coedit(&doc);
        let old = room.join(writer).unwrap();
        let base = room.read(old, writer, TITLE).unwrap().base;
        room.queue(base, writer, Change::Delete).unwrap();
        room.disconnect(old, writer).unwrap();
        assert_eq!(
            room.reconnect(old, |_| denied).err(),
            Some(Error::AccessRevoked)
        );
        let renewed = Access {
            now: denied.now,
            grant: Some(Grant {
                grant_id: 2,
                expires_at: grant.expires_at + Duration::from_secs(60),
                ..grant
            }),
            ..writer
        };
        let current = room.join(renewed).unwrap();
        room.revoke(grant);
        assert_eq!(
            room.flush(old, renewed).err(),
            Some(Error::SessionSuperseded)
        );
        assert_eq!(room.presence(current, renewed).unwrap(), [grant.user_id]);
        let view = room.read(current, renewed, TITLE).unwrap();
        assert_eq!((view.base.version(), view.text), (0, Some("original")));
        let base = view.base;
        room.queue(base, renewed, Change::Replace("new".into()))
            .unwrap();
        assert_eq!(room.flush(current, renewed).unwrap().applied, 1);
        assert_eq!(
            room.read(current, renewed, TITLE).unwrap().text,
            Some("new")
        );
    }
}

fn sheet_handoff<'a>(file: &LocalFile<'a>, epoch: u64) -> xlsx::Handoff<'a> {
    let binding = file.binding;
    xlsx::Handoff {
        grant: xlsx::WriteGrant {
            file: xlsx::FileScope {
                tenant_id: binding.tenant_id,
                space_id: binding.space,
                file_node_id: binding.node,
            },
            actor_id: binding.actor,
            epoch,
        },
        base_version_id: binding.base,
        filename: file.name,
        content_type: CONTENT_TYPE,
        sha256: Digest::from_hex(file.sha256).unwrap(),
        byte_len: file.bytes.len(),
        formula_cache: xlsx::FormulaCache::Unknown,
    }
}

#[test]
fn workbook_return_requires_the_pinned_actor_epoch_and_unmoved_drive_head() {
    let address = CellAddr::from_a1("A1").unwrap();
    let mut book = Workbook::with_sheet_name("Budget").unwrap();
    book.set_cell_value(0, address, CellValue::Number(42.0))
        .unwrap();
    let bytes = book.to_bytes().unwrap();
    let file = LocalFile {
        binding: Binding {
            tenant_id: 7,
            actor: ActorId::new(20).unwrap(),
            space: document().space_id,
            node: NodeId::new(19).unwrap(),
            base: version(30),
            app: desktop::App::MicrosoftOffice,
            family: OfficeFamily::Sheet,
            lock_sha256: Digest([1; 32]),
        },
        name: "budget.xlsx",
        destination: desktop::Destination::Controlled,
        sha256: &token_hash_bytes(&bytes),
        bytes: &bytes,
    };
    let edit = sheet_handoff(&file, 8);
    let grant = edit.grant;
    let drive = || xlsx::DriveHead::new(grant.file, file.binding.base).unwrap();
    for live in [
        None,
        Some(xlsx::WriteGrant { epoch: 9, ..grant }),
        Some(xlsx::WriteGrant {
            actor_id: ActorId::new(21).unwrap(),
            ..grant
        }),
    ] {
        let mut head = drive();
        assert_eq!(
            head.validate_and_advance(live, version(35), edit, file.bytes)
                .err(),
            Some(xlsx::Refusal::GrantMismatch)
        );
        assert_eq!(head.version_id(), file.binding.base);
    }
    let mut head = drive();
    let saved = head
        .validate_and_advance(Some(grant), version(35), edit, file.bytes)
        .unwrap();
    assert_eq!(saved.version_id(), version(35));
    assert_eq!(saved.handoff(), &edit);
    assert_eq!(saved.bytes(), bytes.as_slice());
    let reopened = Workbook::from_bytes(saved.bytes()).unwrap();
    assert_eq!(
        reopened.cell(0, address).unwrap().value,
        CellValue::Number(42.0)
    );
    assert_eq!(
        head.validate_and_advance(Some(grant), version(36), edit, file.bytes)
            .err(),
        Some(xlsx::Refusal::BaseConflict)
    );
    assert_eq!(head.version_id(), saved.version_id());
}

#[tokio::test]
async fn revoking_the_editor_after_desktop_verification_blocks_save_back() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("office.coauthor_desktop_handoff") else {
        return Ok(());
    };
    let mut client = db.connect().await?;
    let owner = fixture::account(&client, "desktop-owner").await?;
    let peer = fixture::account(&client, "desktop-peer").await?;
    let provider = format!("desktop-{}", owner.user);
    let source = Workbook::with_sheet_name(&format!("Sheet{}", owner.user))?.to_bytes()?;
    let sha = token_hash_bytes(&source);

    // Keep the owner connection available for teardown even on assertion failure.
    let result = tokio::spawn(desktop_revocation(
        db,
        owner.user,
        peer.user,
        provider.clone(),
        source,
    ))
    .await;
    xlsx_fixture::cleanup(&mut client, owner.user, &provider, vec![sha]).await?;
    fixture::remove(&client, &peer).await?;
    fixture::remove(&client, &owner).await?;
    result?
}

struct WorkbookFixture {
    space: i64,
    node: i64,
    base: i64,
    nonce: String,
}

async fn seed_workbook(
    client: &mut tokio_postgres::Client,
    owner: i64,
    peer: i64,
    provider: &str,
    source: &[u8],
) -> Result<WorkbookFixture, BoxError> {
    use xlsx_fixture::{run, ADMIN, BASE, CHUNK, FILE, LAUNCH, MEMBER, PROVIDER, SESSION, SPACE};

    let sha = token_hash_bytes(source);
    let tx = client.transaction().await?;
    run(&tx, &ADMIN, &[&owner]).await?;
    let space: i64 = run(&tx, &SPACE, &[&owner]).await?[0].get(0);
    run(&tx, &MEMBER, &[&owner, &space, &peer]).await?;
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
    let nonce = token_hash(&format!("{session}-{peer}"));
    run(&tx, &LAUNCH, &[&session, &peer, &token_hash(&nonce)]).await?;
    tx.commit().await?;
    Ok(WorkbookFixture {
        space,
        node,
        base,
        nonce,
    })
}

async fn desktop_revocation(
    db: Db,
    owner: i64,
    peer: i64,
    provider: String,
    source: Vec<u8>,
) -> Result<(), BoxError> {
    use xlsx_fixture::{run, REVOKE, STATE};

    let mut client = db.connect().await?;
    let factory = request_tx(db.app_dsn(), 4)?;
    let WorkbookFixture {
        space,
        node,
        base,
        nonce,
    } = seed_workbook(&mut client, owner, peer, &provider, &source).await?;
    let before: String = run(&client, &STATE, &[&node, &owner]).await?[0].get(0);
    let launch = projection(&factory, node, &nonce).await.unwrap();
    let actor = ActorId::new(peer).unwrap();
    let user = factory.mint_capability_user(actor, "", "").await.unwrap();
    let tenant_id = user.domain_id().unwrap();
    let binding = Binding {
        tenant_id,
        actor,
        space: SpaceId::new(space).unwrap(),
        node: NodeId::new(node).unwrap(),
        base: version(base),
        app: desktop::App::MicrosoftOffice,
        family: OfficeFamily::Sheet,
        lock_sha256: Digest([2; 32]),
    };
    let file = LocalFile {
        binding,
        name: "p10.xlsx",
        destination: desktop::Destination::Controlled,
        sha256: &token_hash_bytes(&source),
        bytes: &source,
    };
    let mut live = desktop::Live {
        tenant_id,
        launch: &launch,
        grant: Some(binding),
        lock_expires_at: UNIX_EPOCH + Duration::from_secs(60),
        head: desktop::VersionScope {
            tenant_id,
            space_id: binding.space,
            file_id: binding.node,
            version_id: binding.base,
        },
        online_edits: false,
        classification: desktop::Classification::Restricted,
    };
    assert!(callback_allowed(&factory, &launch, &nonce).await.unwrap());
    let pin = desktop::admit(&live, &file, UNIX_EPOCH).unwrap();
    assert_eq!(pin.open_evidence().version, live.head);
    assert!(matches!(
        pin.plan_return(&live, &file, UNIX_EPOCH),
        ReturnPlan::Unchanged(_)
    ));

    let prepared = {
        let mut book = Edit::open(&launch, base, &source).unwrap();
        book.set_value(0, CellAddr::from_a1("A1")?, CellValue::Number(42.0))
            .unwrap();
        book.prepare().unwrap()
    };
    let returned = LocalFile {
        bytes: prepared.bytes(),
        sha256: &token_hash_bytes(prepared.bytes()),
        ..file
    };
    assert!(matches!(
        pin.plan_return(&live, &returned, live.lock_expires_at),
        ReturnPlan::Preserve(desktop::Refusal::ExpiredLock, _)
    ));
    live.online_edits = true;
    assert!(matches!(
        pin.plan_return(&live, &returned, UNIX_EPOCH),
        ReturnPlan::Preserve(desktop::Refusal::ConcurrentEdit, _)
    ));
    live.online_edits = false;
    let moved = desktop::Live {
        head: desktop::VersionScope {
            version_id: version(base + 1),
            ..live.head
        },
        ..live
    };
    assert!(matches!(
        pin.plan_return(&moved, &returned, UNIX_EPOCH),
        ReturnPlan::Preserve(desktop::Refusal::StaleVersion, evidence)
            if evidence.head == moved.head && evidence.binding.base == binding.base
    ));
    let ReturnPlan::Append(candidate) = pin.plan_return(&live, &returned, UNIX_EPOCH) else {
        panic!("the changed workbook should qualify for an append")
    };
    assert_eq!(candidate.bytes(), prepared.bytes());
    let edit = sheet_handoff(&returned, launch["aclEpoch"].as_u64().unwrap());
    let mut head = xlsx::DriveHead::new(edit.grant.file, binding.base).unwrap();

    run(&client, &REVOKE, &[&owner, &space, &peer]).await?;
    let allowed = callback_allowed(&factory, &launch, &nonce).await.unwrap();
    assert!(!allowed);
    live.grant = allowed.then_some(binding);
    let ReturnPlan::Preserve(desktop::Refusal::GrantDenied, receipt) =
        pin.plan_return(&live, &returned, UNIX_EPOCH)
    else {
        panic!("revocation must preserve the local edit")
    };
    assert_eq!(&receipt, candidate.receipt());
    assert_eq!(receipt.returned_sha256.as_deref(), Some(returned.sha256));
    assert_eq!(
        head.validate_and_advance(
            allowed.then_some(edit.grant),
            version(base + 1),
            edit,
            candidate.bytes(),
        )
        .err(),
        Some(xlsx::Refusal::GrantMismatch)
    );
    assert_eq!(head.version_id(), binding.base);

    // Even a caller holding the earlier prepared bytes cannot publish them.
    let request = Request {
        token: &nonce,
        operation_key: "desktop-return",
        operation: [3; 16],
        lock: None,
    };
    let outcome = prepared
        .save(&factory, &user, request, |_, _| async {
            panic!("revoked edit reached storage")
        })
        .await;
    match outcome {
        CommandOutcome::RolledBack(Rejection::Statement(error)) => {
            assert_eq!(error.sqlstate.as_deref(), Some("BZ323"));
        }
        other => panic!("expected a revoked write, got {other:?}"),
    }
    let after: String = run(&client, &STATE, &[&node, &owner]).await?[0].get(0);
    assert_eq!(after, before);
    Ok(())
}
