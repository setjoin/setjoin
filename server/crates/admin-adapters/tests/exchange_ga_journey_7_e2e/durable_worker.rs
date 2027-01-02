//! ARCH-048 Journey 7, #1531. The worker must re-read the exact approved
//! mailbox and the entire journal at *both* restart and MX confirmation.
//! A valid prefix from the same epoch cannot authorize a later observation.
//! See "Restart after signed cutover" in mailboxes/RUNNER_EXCHANGE.md.
//! The original handle needs the published approval and an empty journal.

use super::*;
use futures_util::FutureExt;
use setjoin_admin_adapters::{
    migration_cutover_verify::{
        verify_property_manifest, CutoverEvidence, EstateBinding, Inventory, Trustee,
        VerifiedProperties,
    },
    migration_runner::{
        ews_cutover::{
            lock_ews_targets, Error, LockedFence, MailboxTarget, MessageLocator, ScopedExchangeIo,
            Start,
        },
        Config, Dialer, Orchestrator,
    },
};
use setjoin_conformance::harness::Db;
use setjoin_mailboxes::permission_migrator::MailboxGrant;
use setjoin_pg::{Param, Row, Type, WorkerPool, WorkerTx};
use setjoin_worker_adapters::blob_store::{BoxFuture, ObjectStore};
use std::{panic::AssertUnwindSafe, sync::Arc, time::Duration};

const DELEGATE: i64 = 12;

enum Case {
    Restart,
    RejectedRollback,
    OriginalEmpty,
    OriginalStaleAndDelegateDrift,
}

struct Offline;

impl ObjectStore for Offline {
    fn remove<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
        panic!("receipt replay cannot delete objects")
    }
}

impl ScopedExchangeIo for Replay<'_> {
    fn scope(&self) -> FenceScope {
        JOB
    }
}

fn orchestrator(db: WorkerPool) -> Orchestrator {
    Orchestrator::new(Config {
        db,
        root: String::new(),
        store: Arc::new(Offline),
        dialer: Dialer::custom(
            |_| panic!("receipt replay cannot resolve a provider"),
            |_| panic!("receipt replay cannot connect to a provider"),
        ),
        dispatcher: None,
    })
}

async fn one(tx: &mut WorkerTx, sql: &str, params: &[Param<'_>]) -> Row {
    let rows = tx.query(sql, params).await.unwrap();
    assert_eq!(rows.len(), 1, "expected one fixture row for {sql}");
    rows.into_iter().next().unwrap()
}

// Use the Journey 7 peer's distinct tenant, holder and mailbox identifiers
// only in this test's private clone. Do not seed a fence or patch progress.
async fn seed(db: &WorkerPool, reader: &WorkerPool, clone: &str) {
    let mut tx = db.begin_read_write().await.unwrap();
    let mut other = reader.begin_repeatable_read_only().await.unwrap();
    let backend = "SELECT pg_backend_pid() WHERE current_database()::text=$1
         AND current_user='setjoin_worker' AND session_user='setjoin_worker'";
    let params: [Param<'_>; 1] = [(&clone, Type::TEXT)];
    assert_ne!(
        one(&mut tx, backend, &params).await.get::<_, i32>(0),
        one(&mut other, backend, &params).await.get::<_, i32>(0)
    );
    other.commit().await.unwrap();
    one(
        &mut tx,
        "INSERT INTO domains(id,name,is_local) VALUES($1,'journey7.test',true) RETURNING id",
        &[(&JOB.tenant_id, Type::INT8)],
    )
    .await;
    one(
        &mut tx,
        "INSERT INTO users(id,username,domain_id,email,display_name,password_hash)
         VALUES($1,'owner',$2,'owner@journey7.test','Journey Seven','x') RETURNING id",
        &[(&JOB.holder_id, Type::INT8), (&JOB.tenant_id, Type::INT8)],
    )
    .await;
    let mailbox = one(
        &mut tx,
        "INSERT INTO mailboxes(id,user_id,domain_id,email,display_name,type,is_primary)
         SELECT $1,id,domain_id,email,display_name,'personal',true FROM users
         WHERE id=$2 AND domain_id=$3
         RETURNING message_copy_for_sent_as_enabled,message_copy_for_send_on_behalf_enabled",
        &[
            (&JOB.mailbox_id, Type::INT8),
            (&JOB.holder_id, Type::INT8),
            (&JOB.tenant_id, Type::INT8),
        ],
    )
    .await;
    assert!(!mailbox.get::<_, bool>(0) && !mailbox.get::<_, bool>(1));
    // Only a sharing administrator can change the paired defaults after creation.
    one(
        &mut tx,
        "WITH manager AS (
           INSERT INTO admin_role_groups(name,permissions,domain_scope)
           VALUES ('Journey 7 Sent policy',ARRAY['sharing.manage'],$1) RETURNING id)
         INSERT INTO admin_role_assignments(user_id,role_group_id)
         SELECT $2,id FROM manager RETURNING id",
        &[(&JOB.tenant_id, Type::INT8), (&JOB.holder_id, Type::INT8)],
    )
    .await;
    let job: [Param<'_>; 3] = [
        (&JOB.run_id, Type::INT8),
        (&JOB.mailbox_id, Type::INT8),
        (&JOB.holder_id, Type::INT8),
    ];
    one(
        &mut tx,
        "INSERT INTO migration_jobs(id,user_id,target_mailbox_id,source_type,status,progress)
         SELECT $1,user_id,id,'ews','completed',jsonb_build_object('copied',4)
         FROM mailboxes WHERE id=$2 AND user_id=$3 RETURNING id",
        &job,
    )
    .await;
    one(
        &mut tx,
        "SELECT migration_source_bind(id,'ews','ews:journey7',repeat('a',64))
         FROM migration_jobs WHERE id=$1 AND target_mailbox_id=$2 AND user_id=$3",
        &job,
    )
    .await;
    tx.commit().await.unwrap();
}

async fn seed_delegate(db: &WorkerPool) {
    let mut tx = db.begin_read_write().await.unwrap();
    let params: [Param<'_>; 2] = [(&DELEGATE, Type::INT8), (&JOB.tenant_id, Type::INT8)];
    one(
        &mut tx,
        "INSERT INTO users(id,username,domain_id,email,display_name,password_hash)
         VALUES($1,'delegate',$2,'delegate@journey7.test','Journey Delegate','x') RETURNING id",
        &params,
    )
    .await;
    one(
        &mut tx,
        "INSERT INTO mailboxes(id,user_id,domain_id,email,display_name,type,is_primary)
         SELECT 13,id,domain_id,email,display_name,'personal',true FROM users
         WHERE id=$1 AND domain_id=$2 RETURNING id",
        &params,
    )
    .await;
    one(
        &mut tx,
        "SELECT user_id FROM public.resolve_identity('delegate@journey7.test')
         WHERE user_id=$1 AND domain_id=$2 AND primary_mailbox=13",
        &params,
    )
    .await;
    tx.commit().await.unwrap();
}

// Build the independently reviewed plan through the public estate validator.
// The two Sent flags differ so exchanging their meanings cannot pass.
fn properties(with_delegate: bool) -> VerifiedProperties {
    let empty = json!({"status":"complete_zero","count":0,"items":[]});
    let mut trustees = BTreeMap::new();
    let send_as = if with_delegate {
        let trustee = "b".repeat(64);
        trustees.insert(
            trustee.clone(),
            Trustee {
                tenant_id: JOB.tenant_id,
                user_id: DELEGATE,
                effective: BTreeSet::from([MailboxGrant::SendAs]),
            },
        );
        json!({"status":"complete","count":1,"items":[trustee]})
    } else {
        empty.clone()
    };
    let hash = "a".repeat(64);
    let report = json!({
        "schemaVersion":setjoin_mailboxes::exchange_estate_facts::SCHEMA_VERSION,
        "mailboxes":{"status":"complete","count":1,"items":[{
            "mailboxId":hash,"recipientTypeDetails":"UserMailbox",
            "messageCopyForSentAsEnabled":true,"messageCopyForSendOnBehalfEnabled":false,
            "hiddenFromAddressListsEnabled":false,"legacyExchangeDnPresent":false,
            "legacyExchangeDnHash":"","emailAddresses":{"primarySmtp":1,"secondarySmtp":0,
                "x500":0,"sip":0,"other":0},
            "issueWarningQuota":1,"prohibitSendQuota":2,"prohibitSendReceiveQuota":3,
            "fullAccess":empty,"sendAs":send_as,"grantSendOnBehalfTo":empty
        }]},
        "acceptedDomains":{"status":"complete","count":1,
            "domainTypes":{"authoritative":1,"internalRelay":0,"externalRelay":0}},
        "addressBookPolicies":{"status":"complete_zero","count":0}
    })
    .to_string();
    verify_property_manifest(
        report.as_bytes(),
        &EstateBinding {
            scope: JOB,
            report_sha256: Sha256::digest(report.as_bytes()).into(),
            mailbox_hash: &hash,
            trustees: &trustees,
        },
    )
    .unwrap()
}

async fn set_delegate(db: &WorkerPool, granted: bool) {
    let mut tx = db.begin_read_write().await.unwrap();
    let sql = if granted {
        "SELECT public.mailbox_delegate_grant(m.user_id,m.id,u.email,'send_as')
         FROM mailboxes m JOIN users u ON u.id=$4 AND u.domain_id=m.domain_id AND u.enabled
         WHERE m.id=$1 AND m.user_id=$2 AND m.domain_id=$3"
    } else {
        "SELECT public.mailbox_delegate_revoke(user_id,id,$4)
         FROM mailboxes WHERE id=$1 AND user_id=$2 AND domain_id=$3"
    };
    one(
        &mut tx,
        sql,
        &[
            (&JOB.mailbox_id, Type::INT8),
            (&JOB.holder_id, Type::INT8),
            (&JOB.tenant_id, Type::INT8),
            (&DELEGATE, Type::INT8),
        ],
    )
    .await;
    tx.commit().await.unwrap();
}

async fn sent_policy(db: &WorkerPool, sent_as: bool, behalf: bool) {
    let mut tx = db.begin_read_write().await.unwrap();
    let patch = json!({
        "messageCopyForSentAsEnabled": sent_as,
        "messageCopyForSendOnBehalfEnabled": behalf,
    })
    .to_string();
    one(
        &mut tx,
        "SELECT public.mail_delegation_policy_set($2,id,$4,'Journey 7 Sent policy')
         FROM mailboxes WHERE id=$1 AND user_id=$2 AND domain_id=$3",
        &[
            (&JOB.mailbox_id, Type::INT8),
            (&JOB.holder_id, Type::INT8),
            (&JOB.tenant_id, Type::INT8),
            (&patch, Type::TEXT),
        ],
    )
    .await;
    tx.commit().await.unwrap();
}

async fn observe(reader: &WorkerPool, fence: &MailboxFence, policy: (bool, bool)) -> Vec<u8> {
    assert!(fence.checkpoint().head.is_some());
    observe_mailbox(reader, fence, policy, false).await
}

// Observe committed state through a second worker connection. Compare all job,
// head, journal and delivery columns without printing the signed envelope.
async fn observe_mailbox(
    reader: &WorkerPool,
    fence: &MailboxFence,
    policy: (bool, bool),
    with_delegate: bool,
) -> Vec<u8> {
    let mut tx = reader.begin_repeatable_read_only().await.unwrap();
    let row = one(
        &mut tx,
        "SELECT h.version_sha256,h.fence_epoch::text,h.authority_epoch::text,
             h.journal_sequence,h.journal_sha256,j.progress->>'copied',
             m.message_copy_for_sent_as_enabled,m.message_copy_for_send_on_behalf_enabled,
             sha256(convert_to(jsonb_build_array(to_jsonb(h),to_jsonb(j),
               (SELECT jsonb_agg(to_jsonb(w) ORDER BY sequence) FROM ews_target_write_journal w
                WHERE w.run_id=h.run_id AND w.tenant_id=h.tenant_id
                  AND w.mailbox_id=m.id AND w.holder_id=m.user_id),
               (SELECT jsonb_agg(to_jsonb(d) ORDER BY id,received_at) FROM messages d
                WHERE d.mailbox_id=m.id))::text,'UTF8')),
             (SELECT count(*) FROM messages d WHERE d.mailbox_id=m.id),
             (SELECT count(*) FROM ews_target_write_journal w
              WHERE w.run_id=h.run_id AND w.tenant_id=h.tenant_id
                AND w.mailbox_id=m.id AND w.holder_id=m.user_id),
             octet_length(h.signed_evidence)
         FROM ews_cutover_heads h
         JOIN migration_jobs j ON j.id=h.run_id AND j.user_id=h.holder_id
              AND j.target_mailbox_id=h.mailbox_id AND j.status='completed'
         JOIN mailboxes m ON m.id=h.mailbox_id AND m.user_id=h.holder_id AND m.domain_id=h.tenant_id
         WHERE h.run_id=$1 AND h.tenant_id=$2 AND h.mailbox_id=$3 AND h.holder_id=$4",
        &[
            (&JOB.run_id, Type::INT8),
            (&JOB.tenant_id, Type::INT8),
            (&JOB.mailbox_id, Type::INT8),
            (&JOB.holder_id, Type::INT8),
        ],
    )
    .await;
    let version = fence.version().unwrap();
    assert_eq!(row.get::<_, &[u8]>(0), version.sha256);
    assert_eq!(row.get::<_, String>(1), version.fence_epoch.to_string());
    let sequence = if let Some(head) = fence.checkpoint().head {
        assert_eq!(row.get::<_, &str>(2), "2");
        assert_eq!(row.get::<_, &[u8]>(4), head.sha256);
        assert!(row.get::<_, i32>(11) > 0);
        i64::from(head.sequence)
    } else {
        assert_eq!(row.get::<_, &str>(2), "1");
        assert_eq!(row.get::<_, Option<&[u8]>>(4), None);
        assert_eq!(row.get::<_, Option<i32>>(11), None);
        0
    };
    assert_eq!(row.get::<_, i64>(3), sequence);
    assert_eq!(row.get::<_, &str>(5), "4");
    assert_eq!((row.get::<_, bool>(6), row.get::<_, bool>(7)), policy);
    assert_eq!(row.get::<_, i64>(9), sequence);
    assert_eq!(row.get::<_, i64>(10), sequence);

    // Read every grant on the target, including unexpected users or rights.
    let grants = tx
        .query(
            "SELECT d.user_id,u.domain_id,u.enabled,d.permission,d.granted_by
             FROM mailboxes m JOIN mailbox_delegates d ON d.mailbox_id=m.id
             LEFT JOIN users u ON u.id=d.user_id
             WHERE m.id=$1 AND m.user_id=$2 AND m.domain_id=$3",
            &[
                (&JOB.mailbox_id, Type::INT8),
                (&JOB.holder_id, Type::INT8),
                (&JOB.tenant_id, Type::INT8),
            ],
        )
        .await
        .unwrap();
    if with_delegate {
        assert_eq!(grants.len(), 1);
        let grant = &grants[0];
        assert_eq!(grant.get::<_, i64>(0), DELEGATE);
        assert_eq!(grant.get::<_, i64>(1), JOB.tenant_id);
        assert!(grant.get::<_, bool>(2));
        assert_eq!(grant.get::<_, &str>(3), "send_as");
        assert_eq!(grant.get::<_, i64>(4), JOB.holder_id);
    } else {
        assert!(grants.is_empty());
    }

    // The original EWS inventories stay on the synthetic peer. Only the
    // post-switch SMTP deliveries are materialized in this database.
    let deliveries = tx.query(
        "SELECT w.sequence,w.head_sha256,w.after_sha256,d.message_id,d.body_text,
                d.raw_ref=encode(w.after_sha256,'hex'),t.name
         FROM ews_target_write_journal w
         JOIN messages d ON d.mailbox_id=w.mailbox_id AND d.id=w.message_id AND d.received_at=w.received_at
         JOIN tags t ON t.mailbox_id=d.mailbox_id AND t.id=d.folder_id
         WHERE w.run_id=$1 AND w.tenant_id=$2 AND w.mailbox_id=$3 AND w.holder_id=$4
           AND w.protocol='smtp' AND w.authority_epoch=2 AND w.before_sha256 IS NULL
         ORDER BY w.sequence",
        &[
            (&JOB.run_id, Type::INT8), (&JOB.tenant_id, Type::INT8),
            (&JOB.mailbox_id, Type::INT8), (&JOB.holder_id, Type::INT8),
        ],
    ).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(deliveries.len(), fence.records().len());
    for (d, record) in deliveries.iter().zip(fence.records()) {
        let id = i64::from(record.head.sequence) + RETRIED;
        assert_eq!(d.get::<_, i64>(0), i64::from(record.head.sequence));
        assert_eq!(d.get::<_, &[u8]>(1), record.head.sha256);
        assert_eq!(d.get::<_, &[u8]>(2), record.write.after.unwrap());
        assert_eq!(d.get::<_, String>(3), format!("<{id}@journey7.test>"));
        assert_eq!(d.get::<_, String>(4), format!("Synthetic delivery {id}"));
        assert!(d.get::<_, bool>(5));
        assert_eq!(d.get::<_, &str>(6), FOLDER);
    }
    row.get(8)
}

async fn deliver(
    writer: &Orchestrator,
    signed: SignedCutover<'_>,
    fence: &mut MailboxFence,
    id: i64,
) {
    let message_id = format!("<{id}@journey7.test>");
    let body = format!("Synthetic delivery {id}");
    let raw = format!("Message-ID: {message_id}\r\nFrom: sender@outside.test\r\nTo: owner@journey7.test\r\n\r\n{body}\r\n");
    let digest = Sha256::digest(raw.as_bytes());
    let write = TargetWrite {
        authority_epoch: signed.checkpoint.authority_epoch,
        protocol: Protocol::Smtp,
        operation_id: i128::from(1000 + id).to_be_bytes(),
        mailbox_id: MAILBOX,
        object_id: i128::from(id).to_be_bytes(),
        before: None,
        after: Some(digest.into()),
    };
    let params = json!({
        "p_raw_ref":format!("{digest:x}"), "p_message_id":message_id,
        "p_from_addr":"sender@outside.test", "p_rcpt_addr":"owner@journey7.test",
        "p_to_addrs":[{"email":"owner@journey7.test"}], "p_cc_addrs":[], "p_bcc_addrs":[],
        "p_body_text":body, "p_size_bytes":raw.len(), "p_has_attachments":false,
        "p_spam_score":0, "p_is_external":true, "p_is_name_spoof":false,
        "p_suppress_vacation":true
    })
    .to_string();
    let prior = fence.version().unwrap();
    let committed = writer
        .commit_ews_write(
            JOB,
            prior,
            signed,
            fence.records(),
            write,
            async |tx, record| {
                assert_eq!(record.write, write);
                let row = one(
                    tx,
                    "SELECT message_id,to_char(received_at AT TIME ZONE 'UTC',
                      'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
                 FROM smtp_inbound_deliver_v2($1::jsonb,'sender@outside.test','owner@journey7.test')
                 WHERE subject_mailbox_id=$2 AND subject_user_id=$3 AND outcome='delivered'
                   AND publication_enrolled",
                    &[
                        (&params, Type::TEXT),
                        (&JOB.mailbox_id, Type::INT8),
                        (&JOB.holder_id, Type::INT8),
                    ],
                )
                .await;
                Ok(MessageLocator {
                    message_id: row.get(0),
                    received_at: row.get(1),
                })
            },
        )
        .await
        .unwrap();
    let head = fence.append(prior, write).unwrap();
    assert_eq!(i64::from(head.sequence), id - RETRIED);
    assert_eq!(committed, fence.version().unwrap());
    assert_ne!(committed.sha256, prior.sha256);
    assert_eq!(committed.fence_epoch, prior.fence_epoch);
}

fn assert_completed(completed: MigrationReceipt, frozen: &Frozen) {
    assert_eq!(completed.cutover.key.batch_id, BATCH);
    assert_eq!(completed.cutover.key.phase, Phase::Cutover);
    assert!(completed.cutover.mx_flip_confirmed);
    assert_eq!(completed.cutover.resulting_phase, Phase::Completed);
    assert_eq!(
        completed.sync,
        SyncTotals {
            pages: 3,
            applied: 4,
            quarantined: 0
        }
    );
    assert_eq!(completed.cutover.key.attempt, 1);
    assert_eq!(completed.cutover.step, Step::AdvanceTo(Phase::Completed));
    assert_eq!(completed.cutover.sequence, 6);
    assert_eq!(completed.pst, frozen.step.pst);
}

async fn lock_target(db: &WorkerPool, target: &MailboxTarget<'_>) -> (WorkerTx, LockedFence) {
    let mut tx = db.begin_read_write().await.unwrap();
    let mut locked = lock_ews_targets(&mut tx, std::slice::from_ref(target))
        .await
        .unwrap();
    (tx, locked.remove(&MAILBOX).unwrap())
}

// #1531. A rolled-back transaction cannot publish the freeze. Retrying the
// same freeze must preserve the one accepted delivery and its journal head.
async fn freeze_after_abort(
    writer: &Orchestrator,
    reader: &WorkerPool,
    fence: &mut MailboxFence,
    active: &MailboxTarget<'_>,
    policy: (bool, bool),
    before: &[u8],
) -> FenceVersion {
    let at = active.signed.checkpoint.cutover_at + 1;
    let delivered = active.records[0].head;
    let proposed = {
        let (mut tx, mut locked) = lock_target(writer.worker(), active).await;
        let (version, head) = locked.freeze_target_in_tx(&mut tx, at).await.unwrap();
        assert_eq!(head, delivered);
        assert_eq!(version.fence_epoch, active.expected.fence_epoch + 1);
        tx.rollback().await.unwrap();
        version
    };
    assert_eq!(observe(reader, fence, policy).await, before);
    assert_eq!(writer.ews_fence_version(JOB).await, Ok(active.expected));

    let (mut tx, mut locked) = lock_target(writer.worker(), active).await;
    assert_eq!(
        locked.freeze_target_in_tx(&mut tx, at).await,
        Ok((proposed, delivered))
    );
    tx.commit().await.unwrap();
    assert_eq!(fence.freeze_target(active.expected, at), Ok(delivered));
    assert_eq!(fence.version(), Ok(proposed));
    assert_eq!(fence.check_source_commit(proposed), Err(FenceError::Frozen));
    proposed
}

async fn exercise(worker: url::Url, clone: &str, case: Case) {
    let db = WorkerPool::from_dsn(worker.as_str(), 1).unwrap();
    let reader = WorkerPool::from_dsn(worker.as_str(), 1).unwrap();
    seed(&db, &reader, clone).await;
    let with_delegate = matches!(case, Case::OriginalStaleAndDelegateDrift);
    if with_delegate {
        seed_delegate(&db).await;
    }
    let approved = (true, false);
    sent_policy(&db, approved.0, approved.1).await;
    let writer = orchestrator(db);
    let (peer, frozen) = crash_after_publication();
    let source = inventory(&peer.source);
    let target = inventory(&peer.target);
    let evidence = CutoverEvidence {
        source: Inventory {
            scope: JOB,
            mail: &source,
            meetings: &[],
        },
        target: Inventory {
            scope: JOB,
            mail: &target,
            meetings: &[],
        },
        mapping: &Mapping::default(),
    };

    // Publish the original final page and sign-off through the worker.
    let mut budget = new_budget();
    let engine = replay_to_freeze(&peer, &frozen, &mut budget).unwrap();
    let mut migration = writer
        .freeze_ews(
            engine,
            properties(with_delegate),
            Start::Fresh {
                fence_epoch: 10,
                authority_epoch: 1,
                frozen_at_unix: 90,
            },
        )
        .await
        .unwrap();
    assert_eq!(migration.version(), frozen.version);
    let mut final_page = Replay {
        previous: frozen.cursor.as_deref(),
        page: &peer.published[2],
    };
    for expected in [
        SyncStatus::Pending,
        SyncStatus::Pending,
        SyncStatus::Committed {
            progress: peer.published[2].progress,
            last: true,
        },
    ] {
        assert_eq!(
            migration
                .sync_next(FOLDER, &mut budget, &mut final_page)
                .await,
            Ok(expected)
        );
    }
    let (evidence_sha256, bound) = migration.signing_evidence(&evidence).await.unwrap();
    let mut fence = MailboxFence::restore(frozen.fence, frozen.version, None, &[]).unwrap();
    if !matches!(case, Case::Restart | Case::RejectedRollback) {
        // Even with a complete final page and signing digest, no approval exists yet.
        assert!(fence.checkpoint().head.is_none());
        let unsigned = observe_mailbox(&reader, &fence, approved, with_delegate).await;
        assert_eq!(
            migration.confirm_mx_flip().await,
            Err(Error::Fence(FenceError::InvalidTransition))
        );
        assert_eq!(migration.version(), frozen.version);
        assert_eq!(
            observe_mailbox(&reader, &fence, approved, with_delegate).await,
            unsigned
        );
    }
    let now = u64::try_from(jiff::Timestamp::now().as_second()).unwrap();
    let checkpoint = CutoverCheckpoint {
        cutover_at: now,
        rollback_until: now + 3600,
        ..transfer(1, bound)
    };
    let (owners, receipt) = sign(&checkpoint);
    let signed = SignedCutover {
        checkpoint: &checkpoint,
        owners: &owners,
        receipt: &receipt,
        evidence_sha256,
    };
    let published = migration.sign_off(&evidence, signed, now).await.unwrap();
    let original = match case {
        Case::Restart | Case::RejectedRollback => {
            // Lose the original handle immediately after publication.
            drop(migration);
            None
        }
        Case::OriginalEmpty | Case::OriginalStaleAndDelegateDrift => Some(migration),
    };
    let head = fence.cutover(frozen.version, signed, now).unwrap();
    assert_eq!(head.sequence, 0);
    assert_eq!(fence.checkpoint().head, Some(head));
    assert_eq!(published, fence.version().unwrap());
    let empty = observe_mailbox(&reader, &fence, approved, with_delegate).await;

    // Replay the same EWS receipts for every resume, never the new arrivals.
    let recovered = orchestrator(WorkerPool::from_dsn(worker.as_str(), 1).unwrap());
    let resume = |expected, records| {
        let (engine, _) = replay_cutover(&peer, &frozen);
        recovered.resume_ews_cutover(
            engine,
            properties(with_delegate),
            &evidence,
            MailboxTarget {
                scope: JOB,
                expected,
                signed,
                records,
            },
        )
    };
    if let Some(mut original) = original {
        assert_eq!(original.version(), published);
        if matches!(case, Case::OriginalEmpty) {
            assert_completed(original.confirm_mx_flip().await.unwrap(), &frozen);
            assert_eq!(observe(&reader, &fence, approved).await, empty);
            assert_eq!(
                original.confirm_mx_flip().await,
                Err(Error::Engine(EngineError::Cutover(
                    CutoverError::InvalidTransition
                )))
            );
            assert_eq!(observe(&reader, &fence, approved).await, empty);
            return;
        }

        // The original handle has never confirmed MX. A real append invalidates
        // its empty journal even though the epoch and approved grants still match.
        deliver(&writer, signed, &mut fence, POST_MX).await;
        let latest = fence.version().unwrap();
        assert_eq!(latest.fence_epoch, published.fence_epoch);
        assert_ne!(latest.sha256, published.sha256);
        let granted = || observe_mailbox(&reader, &fence, approved, true);
        let committed = granted().await;
        assert_ne!(committed, empty);
        assert_eq!(
            original.confirm_mx_flip().await,
            Err(Error::Fence(FenceError::JournalMismatch))
        );
        assert_eq!(original.version(), published);
        assert_eq!(granted().await, committed);
        drop(original);

        // Start from good proof and a live, approved Send As grant. Only the
        // grant changes between this successful resume and MX confirmation.
        let records = fence.records();
        assert_eq!(records.len(), 1);
        let mut current = resume(latest, records).await.unwrap();
        assert_eq!(granted().await, committed);
        set_delegate(writer.worker(), false).await;
        assert_eq!(observe(&reader, &fence, approved).await, committed);
        assert_eq!(
            resume(latest, records).await.err(),
            Some(Error::PropertiesChanged)
        );
        assert_eq!(observe(&reader, &fence, approved).await, committed);
        assert_eq!(
            current.confirm_mx_flip().await,
            Err(Error::PropertiesChanged)
        );
        assert_eq!(observe(&reader, &fence, approved).await, committed);

        set_delegate(writer.worker(), true).await;
        assert_eq!(granted().await, committed);
        assert_completed(current.confirm_mx_flip().await.unwrap(), &frozen);
        assert_eq!(granted().await, committed);
        assert_eq!(
            current.confirm_mx_flip().await,
            Err(Error::Engine(EngineError::Cutover(
                CutoverError::InvalidTransition
            )))
        );
        assert_eq!(granted().await, committed);
        return;
    }

    deliver(&writer, signed, &mut fence, POST_MX).await;
    let prior = fence.version().unwrap();
    let prefix = fence.records().to_vec();
    let first = observe(&reader, &fence, approved).await;
    let mut stale = resume(prior, prefix.as_slice()).await.unwrap();
    if matches!(case, Case::RejectedRollback) {
        assert_eq!(prefix.len(), 1);
        let delivered = prefix[0].head;
        assert_eq!(delivered.sequence, 1);
        assert!(delivered.sequence < checkpoint.max_writes);
        let active = MailboxTarget {
            scope: JOB,
            expected: prior,
            signed,
            records: &prefix,
        };
        let version =
            freeze_after_abort(&writer, &reader, &mut fence, &active, approved, &first).await;
        let retained = observe(&reader, &fence, approved).await;
        assert_ne!(retained, first);
        let restarted = orchestrator(WorkerPool::from_dsn(worker.as_str(), 1).unwrap());
        assert_eq!(restarted.ews_fence_version(JOB).await, Ok(version));
        let target = MailboxTarget {
            expected: version,
            ..active
        };

        // Always lock with the complete journal. Change only the rollback
        // input under test. The synthetic flags do not attest any inverses.
        let at = checkpoint.cutover_at + 2;
        for (proof, time, reconciled, error) in [
            (delivered, at, false, FenceError::SourceUnreconciled),
            (head, at, true, FenceError::JournalMismatch),
            (
                delivered,
                checkpoint.rollback_until,
                true,
                FenceError::OutsideRollbackWindow,
            ),
        ] {
            let (mut tx, mut locked) = lock_target(restarted.worker(), &target).await;
            let result = locked
                .finish_rollback_in_tx(&mut tx, proof, time, reconciled)
                .await;
            tx.rollback().await.unwrap();
            assert_eq!(result, Err(Error::Fence(error)));
            assert_eq!(observe(&reader, &fence, approved).await, retained);
        }
        assert_eq!(
            stale.confirm_mx_flip().await,
            Err(Error::Fence(FenceError::EpochMismatch))
        );
        assert_eq!(observe(&reader, &fence, approved).await, retained);
        let (engine, _) = replay_cutover(&peer, &frozen);
        assert_eq!(
            restarted
                .resume_ews_cutover(engine, properties(false), &evidence, target)
                .await
                .err(),
            Some(Error::Fence(FenceError::InvalidTransition))
        );
        assert_eq!(observe(&reader, &fence, approved).await, retained);

        let id = POST_MX + 1;
        let raw = format!("Message-ID: <{id}@journey7.test>\r\n\r\nSynthetic delivery {id}\r\n");
        let second = TargetWrite {
            operation_id: i128::from(1000 + id).to_be_bytes(),
            object_id: i128::from(id).to_be_bytes(),
            after: Some(Sha256::digest(raw.as_bytes()).into()),
            ..prefix[0].write
        };
        assert_eq!(
            restarted
                .commit_ews_write::<MessageLocator>(
                    JOB,
                    version,
                    signed,
                    &prefix,
                    second,
                    async |_, _| panic!("frozen target admitted a new SMTP delivery"),
                )
                .await,
            Err(Error::Fence(FenceError::Frozen))
        );
        assert_eq!(observe(&reader, &fence, approved).await, retained);
        return;
    }
    // A lost SMTP acknowledgement cannot cause a second delivery. Check
    // before the journal fills so capacity cannot mask an operation replay.
    assert_eq!(
        writer
            .commit_ews_write::<MessageLocator>(
                JOB,
                prior,
                signed,
                &prefix,
                prefix[0].write,
                async |_, _| panic!("duplicate SMTP mutation was admitted"),
            )
            .await,
        Err(Error::Fence(FenceError::DuplicateOperation))
    );
    assert_eq!(observe(&reader, &fence, approved).await, first);
    deliver(&writer, signed, &mut fence, POST_MX + 1).await;
    let latest = fence.version().unwrap();
    let records = fence.records();
    let committed = observe(&reader, &fence, approved).await;
    assert_ne!(committed, first);
    assert_eq!(recovered.ews_fence_version(JOB).await, Ok(latest));

    for _ in 0..2 {
        assert_eq!(
            stale.confirm_mx_flip().await,
            Err(Error::Fence(FenceError::JournalMismatch))
        );
        assert_eq!(observe(&reader, &fence, approved).await, committed);
    }
    let reversed = [records[1], records[0]];
    for (expected, journal, error) in [
        (prior, prefix.as_slice(), FenceError::JournalMismatch),
        (latest, prefix.as_slice(), FenceError::JournalMismatch),
        (latest, reversed.as_slice(), FenceError::JournalMismatch),
        (prior, records, FenceError::EpochMismatch),
        (
            FenceVersion {
                scope: FenceScope {
                    tenant_id: JOB.tenant_id + 1,
                    ..JOB
                },
                ..latest
            },
            records,
            FenceError::ScopeMismatch,
        ),
    ] {
        assert_eq!(
            resume(expected, journal).await.err(),
            Some(Error::Fence(error))
        );
        assert_eq!(observe(&reader, &fence, approved).await, committed);
    }

    // Both independent Sent-copy settings must be live at confirmation.
    // A refusal leaves the same recovered handle usable after remediation.
    let mut current = resume(latest, records).await.unwrap();
    for changed in [(false, false), (true, true)] {
        sent_policy(writer.worker(), changed.0, changed.1).await;
        let mismatch = || Error::SentCopyMismatch {
            required_sent_as: true,
            required_on_behalf: false,
        };
        assert_eq!(observe(&reader, &fence, changed).await, committed);
        assert_eq!(resume(latest, records).await.err(), Some(mismatch()));
        assert_eq!(observe(&reader, &fence, changed).await, committed);
        assert_eq!(current.confirm_mx_flip().await, Err(mismatch()));
        assert_eq!(observe(&reader, &fence, changed).await, committed);
    }
    sent_policy(writer.worker(), approved.0, approved.1).await;
    let completed = current.confirm_mx_flip().await.unwrap();
    assert_completed(completed, &frozen);
    assert_eq!(observe(&reader, &fence, approved).await, committed);
    assert_eq!(
        current.confirm_mx_flip().await,
        Err(Error::Engine(EngineError::Cutover(
            CutoverError::InvalidTransition
        )))
    );
    assert_eq!(observe(&reader, &fence, approved).await, committed);
}

async fn in_private_clone(case: Case) {
    // The journal is append-only. Clone the idle schema as in ad_lifecycle_interop,
    // so every public transaction can commit and cleanup never disables a trigger.
    let lane = Db::for_case("journey7-durable-worker").expect("requires a disposable PG lane");
    let mut worker = url::Url::parse(lane.worker.as_deref().expect("explicit DB_WORKER_DSN"))
        .expect("worker database URL");
    let template = std::env::var("LANE_TEMPLATE_DB").expect("requires an idle LANE_TEMPLATE_DB");
    assert!(
        (1..=63).contains(&template.len())
            && template
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
            && !matches!(template.as_str(), "postgres" | "template0" | "template1")
    );
    let admin = lane.connect().await.unwrap();
    let assigned = worker.path().trim_start_matches('/');
    assert!(
        admin
            .query_one(
                "SELECT current_database()::text=$1 AND current_database()::text<>$2
         AND current_setting('server_version_num')::integer >= 170000
         AND EXISTS (SELECT FROM pg_database WHERE datname::text=$2)
         AND NOT EXISTS (SELECT FROM pg_stat_activity WHERE datname::text=$2)",
                &[&assigned, &template],
            )
            .await
            .unwrap()
            .get::<_, bool>(0),
        "expected a matching lane and separate idle PG17+ template"
    );

    let clone = format!("journey7_e2e_{:032x}", rand::random::<u128>());
    worker.set_path(&clone);
    eprintln!("Creating disposable Journey 7 database {clone}");
    admin
        .batch_execute(&format!(
            "CREATE DATABASE \"{clone}\" TEMPLATE \"{template}\""
        ))
        .await
        .expect("create private Journey 7 database");
    let result = AssertUnwindSafe(tokio::time::timeout(
        Duration::from_secs(90),
        exercise(worker, &clone, case),
    ))
    .catch_unwind()
    .await;
    admin
        .batch_execute(&format!("DROP DATABASE \"{clone}\" WITH (FORCE)"))
        .await
        .expect("remove private Journey 7 database");
    eprintln!("Removed disposable Journey 7 database {clone}");
    result
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        .expect("Journey 7 timed out");
}

#[tokio::test]
async fn original_confirmation_requires_sign_off_and_completes_an_empty_journal_once() {
    in_private_clone(Case::OriginalEmpty).await;
}

#[tokio::test]
async fn original_confirmation_rejects_an_append_and_resume_rechecks_live_delegate_grants() {
    in_private_clone(Case::OriginalStaleAndDelegateDrift).await;
}

#[tokio::test]
async fn resume_and_confirm_recheck_same_epoch_arrivals_and_sent_policy() {
    in_private_clone(Case::Restart).await;
}

#[tokio::test]
async fn restart_preserves_frozen_head_after_rejected_rollback() {
    in_private_clone(Case::RejectedRollback).await;
}
