//! Synthetic AD export replay. Only the directory read is a fixture. This
//! exercises the normalized worker and PostgreSQL, not LDAP, login or Outlook.
use super::{one, AdClient, ClientConfig, Db, Param, Type, WorkerPool, WorkerTx};
use setjoin_directory_sync::{
    ad::{guid_from_string, guid_to_string},
    ldap::{canonical_address, entry_disabled, new_uuid, SyncResult},
};
use setjoin_worker_adapters::directory_sync_workers::{
    ad_runtime::{AdConnector, AdWorker},
    ldap_normalized::{sync_with, Connector, FetchError, Object},
};

#[derive(Clone, Copy)]
struct Snapshot {
    usn: i64,
    uac: u32,
    display: &'static str,
    mail: &'static str,
    title: &'static str,
    phone: &'static str,
}

// BEGIN SYNTHETIC AD EXPORT. One object, in observation order.
const GUID: &str = "df156d0e-bce1-43a3-8d72-e759ef92bd8b";
const MAIL: &str = "member@ad-export.test";
const UPN: &str = "member@ad-export.test";
const EDIT: Snapshot = Snapshot {
    usn: 103,
    uac: 512,
    display: "Renée 李",
    mail: "Member@AD-EXPORT.TEST",
    title: "Research Lead",
    phone: "",
};
const DISABLE_STEP: usize = 2;
const SNAPSHOTS: [Snapshot; 4] = [
    Snapshot {
        usn: 101,
        uac: 512,
        display: "Export Member",
        mail: MAIL,
        title: "Analyst",
        phone: "+1 202 555 0100",
    },
    EDIT,
    Snapshot {
        usn: 105,
        uac: 514,
        ..EDIT
    },
    Snapshot {
        usn: 109,
        uac: 512,
        display: "Renamed Member",
        mail: MAIL,
        title: "Director",
        phone: "+1 202 555 0109",
    },
];
const FINAL_STEP: usize = SNAPSHOTS.len() - 1;
// END SYNTHETIC AD EXPORT

pub(super) fn validate_snapshots() -> &'static str {
    let guid = guid_from_string(GUID).expect("canonical objectGUID");
    assert!(guid != [0; 16] && guid_to_string(&guid) == GUID);
    for address in [MAIL, UPN] {
        assert!(address.len() <= 254 && !address.contains(char::is_whitespace));
        let (local, domain) = address.split_once('@').expect("exported address");
        assert!(!local.is_empty() && !domain.is_empty() && !domain.contains('@'));
        assert!(!address.contains(char::is_control));
    }
    assert!(canonical_address(MAIL) == MAIL);
    let mut previous = 0;
    for (index, snapshot) in SNAPSHOTS.iter().enumerate() {
        assert!(snapshot.usn > previous);
        assert_eq!(snapshot.uac & 2 != 0, index == DISABLE_STEP);
        assert_eq!(canonical_address(snapshot.mail), MAIL);
        assert!((1..=128).contains(&snapshot.display.len()));
        assert!(
            snapshot.display.trim() == snapshot.display
                && !snapshot.display.contains(char::is_control)
        );
        previous = snapshot.usn;
    }
    MAIL.split_once('@').unwrap().1
}

struct ExportPage<'a> {
    ad: AdConnector<'a>,
    // A page can be fetched only once. None forbids even the first fetch.
    snapshots: std::sync::Mutex<Option<&'a [Snapshot]>>,
    previous: i64,
}

impl Connector for ExportPage<'_> {
    fn label(&self) -> &'static str {
        self.ad.label()
    }
    fn forbid_duplicates(&self) -> bool {
        self.ad.forbid_duplicates()
    }
    fn decode_cursor(&self, committed: &str) -> Result<String, String> {
        self.ad.decode_cursor(committed)
    }
    fn encode_cursor(&self, state: &str) -> String {
        self.ad.encode_cursor(state)
    }

    async fn fetch(&self, before: &str) -> Result<(Vec<Object>, String), FetchError> {
        // No page is available when another worker owns the lease or a
        // restarted worker must drain its durable blocked batch first.
        let snapshots = self
            .snapshots
            .lock()
            .unwrap()
            .take()
            .expect("unexpected export read");
        assert!(snapshots.len() <= 2);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(before).expect("AD export cursor"),
            serde_json::json!({"usn": self.previous.to_string()})
        );
        let mut after = self.previous;
        let objects = snapshots
            .iter()
            .map(|row| {
                after = after.max(row.usn);
                Object {
                    subject: GUID.into(),
                    email: row.mail.into(),
                    upn: UPN.into(),
                    display_name: row.display.into(),
                    disabled: entry_disabled("", "", &row.uac.to_string()),
                    cursor_value: row.usn.to_string(),
                    tombstone: false,
                    relation_key: String::new(),
                    manager_relation_key: String::new(),
                    manager_subject: String::new(),
                    first_name: String::new(),
                    last_name: String::new(),
                    job_title: row.title.into(),
                    phone: row.phone.into(),
                    department: String::new(),
                }
            })
            .collect();
        let cursor = serde_json::json!({"usn": after.to_string()});
        Ok((objects, cursor.to_string()))
    }
}

struct Source {
    worker: AdWorker,
    id: i64,
    generation: i64,
}

impl Source {
    async fn seed(tx: &mut WorkerTx, db: &WorkerPool) -> Self {
        let source_key = new_uuid();
        let row = one(
            tx,
            "INSERT INTO identity_sources(source_key,display_name,kind,capabilities,state)
             SELECT $1,'AD export replay',kind,capabilities,'active'
             FROM identity_sources WHERE source_key='legacy:ad' RETURNING id,generation",
            &[(&source_key, Type::TEXT)],
        )
        .await;
        // Configured locally only so the real AdConnector owns cursor handling
        // and duplicate policy. ExportPage never invokes its network fetch.
        let client = AdClient::configured(&ClientConfig {
            host: super::DOMAIN.into(),
            base_dn: super::BASE.into(),
            transport: "ldaps".into(),
            port: 636,
            subject_attribute: "objectGUID".into(),
            ..Default::default()
        })
        .unwrap();
        Self {
            id: row.get(0),
            generation: row.get(1),
            worker: AdWorker {
                client,
                db: db.clone(),
                instance: new_uuid(),
                source_key,
                interval_min: 15,
            },
        }
    }

    async fn cycle(
        &self,
        previous: i64,
        snapshots: Option<&[Snapshot]>,
    ) -> Result<SyncResult, String> {
        let worker = &self.worker;
        let page = ExportPage {
            ad: AdConnector(worker),
            snapshots: std::sync::Mutex::new(snapshots),
            previous,
        };
        sync_with(&page, &worker.db, &worker.instance, &worker.source_key).await
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Receipt {
    // Keep distinct identity, mailbox and provisioning link IDs across cycles.
    identity: (i64, i64, i64),
    batch: String,
    events: (i64, i64),
    revocation: Option<i64>,
}

async fn observe(
    reader: &WorkerPool,
    source: &Source,
    domain: i64,
    step: usize,
    empty_polls: i64,
) -> Receipt {
    observe_attempt(reader, source, domain, step, empty_polls, 1).await
}

async fn observe_attempt(
    reader: &WorkerPool,
    source: &Source,
    domain: i64,
    step: usize,
    empty_polls: i64,
    attempts: i32,
) -> Receipt {
    let mut tx = reader.begin_repeatable_read_only().await.unwrap();
    let snapshot = SNAPSHOTS[step];
    let enabled = step != DISABLE_STEP;
    // The source cursor advances on disable. The user projection retains
    // the USN from the last applied upsert until reactivation.
    let user_usn = if enabled {
        snapshot.usn
    } else {
        SNAPSHOTS[DISABLE_STEP - 1].usn
    };
    let row = one(
        &mut tx,
        "SELECT u.id,m.id,l.id,b.batch_id::text,e.id,c.id,r.id,
                (SELECT count(*) FROM identity_source_batches WHERE source_id=s.id),
                (SELECT count(*) FROM identity_source_inbox WHERE source_id=s.id),
                (SELECT count(*) FROM identity_link_events WHERE source_id=s.id
                   AND action IN ('source_entry_applied','source_cursor_committed')),
                u.job_title,u.phone,
                (SELECT count(*) FROM identity_source_batches z
                 WHERE z.source_id=s.id AND z.source_generation=s.generation
                   AND z.remote_cursor=s.committed_cursor AND z.state='completed'
                   AND z.entry_count=0 AND z.applied_count=0 AND z.quarantined_count=0
                   AND EXISTS (SELECT FROM identity_link_events ev WHERE ev.source_id=s.id
                       AND ev.action='source_cursor_committed'
                       AND ev.metadata->>'batchId'=z.batch_id::text
                       AND ev.after_digest=z.remote_cursor_digest)) AS empty_batches
         FROM identity_sources s
         JOIN user_identity_links l ON l.source_id=s.id AND l.state='active'
            AND l.external_subject=$4 AND 'provision'=ANY(l.purposes)
         JOIN user_lifecycle_authorities a ON a.user_id=l.user_id AND a.link_id=l.id
            AND a.authority_kind='source'
         JOIN users u ON u.id=l.user_id AND u.domain_id=$3 AND u.sync_source='ad'
         JOIN mailboxes m ON m.user_id=u.id AND m.domain_id=u.domain_id AND m.is_primary
            AND m.type='personal' AND m.email=u.email
         JOIN identity_source_batches b ON b.source_id=s.id AND b.source_generation=s.generation
            AND b.remote_cursor=s.committed_cursor AND b.state='completed'
            AND b.entry_count=1 AND b.applied_count=1 AND b.quarantined_count=0
         JOIN identity_source_inbox i ON i.source_id=s.id AND i.batch_id=b.batch_id
            AND i.object_key=l.external_subject AND i.immutable_subject=l.external_subject
            AND i.state='applied' AND i.attempt_count=$11 AND i.sanitized_payload->>'cursorValue'=$7
            AND i.sanitized_payload->>'email'=$5
         JOIN identity_link_events e ON e.id=i.applied_event_id AND e.source_id=s.id
            AND e.user_id=u.id AND e.link_id=l.id AND e.action='source_entry_applied'
            AND e.metadata->>'batchId'=b.batch_id::text
         JOIN identity_link_events c ON c.source_id=s.id AND c.action='source_cursor_committed'
            AND c.metadata->>'batchId'=b.batch_id::text AND c.after_digest=b.remote_cursor_digest
         LEFT JOIN session_revocations r ON r.user_id=u.id AND r.scope='all'
            AND r.reason='identity_source_disable' AND r.expires_at>now()
         WHERE s.id=$1 AND s.generation=$2 AND s.state='active'
           AND s.committed_cursor=jsonb_build_object('usn',$7::text) AND s.pending_cursor IS NULL
           AND s.last_error_code IS NULL AND s.last_success_at IS NOT NULL
           AND u.ad_object_guid=$4::text::uuid AND u.email=$5 AND u.ad_upn=$6
           AND u.display_name=$8 AND u.enabled=$9 AND u.ad_usn_changed=$10
           AND (SELECT count(*) FROM users WHERE domain_id=u.domain_id)=1
           AND (SELECT count(*) FROM mailboxes WHERE user_id=u.id)=1
           AND (SELECT count(*) FROM user_identity_links WHERE user_id=u.id)=1
           AND NOT EXISTS (SELECT FROM identity_source_leases WHERE source_id=s.id)
           AND NOT EXISTS (SELECT FROM sessions WHERE user_id=u.id)",
        &[
            (&source.id, Type::INT8),
            (&source.generation, Type::INT8),
            (&domain, Type::INT8),
            (&GUID, Type::TEXT),
            (&MAIL, Type::TEXT),
            (&UPN, Type::TEXT),
            (&snapshot.usn.to_string(), Type::TEXT),
            (&snapshot.display, Type::TEXT),
            (&enabled, Type::BOOL),
            (&user_usn, Type::INT8),
            (&attempts, Type::INT4),
        ],
    )
    .await;
    tx.commit().await.unwrap();
    let count = step as i64 + 1;
    // An empty poll completes its own batch and commits the existing cursor
    // without applying an object or replacing its last nonempty receipt.
    assert_eq!(row.get::<_, i64>(7), count + empty_polls);
    assert_eq!(row.get::<_, i64>(8), count);
    assert_eq!(row.get::<_, i64>(9), 2 * count + empty_polls);
    assert_eq!(row.get::<_, i64>("empty_batches"), empty_polls);
    assert_eq!(row.get::<_, &str>("job_title"), snapshot.title);
    assert_eq!(
        row.get::<_, Option<&str>>("phone"),
        (!snapshot.phone.is_empty()).then_some(snapshot.phone)
    );
    let revocation: Option<i64> = row.get(6);
    assert_eq!(revocation.is_some(), step >= DISABLE_STEP);
    let user_id: i64 = row.get(0);
    let mailbox_id: i64 = row.get(1);
    assert_ne!(
        user_id, mailbox_id,
        "AD fixture must distinguish account scopes"
    );
    Receipt {
        identity: (user_id, mailbox_id, row.get(2)),
        batch: row.get(3),
        events: (row.get(4), row.get(5)),
        revocation,
    }
}

async fn check_discovery(reader: &WorkerPool, source: &Source) {
    let rival = new_uuid();
    let lease: [Param<'_>; 3] = [
        (&source.id, Type::INT8),
        (&source.generation, Type::INT8),
        (&rival, Type::TEXT),
    ];
    let mut tx = source.worker.db.begin_read_write().await.unwrap();
    assert!(one(
        &mut tx,
        "SELECT identity_source_lease_acquire($1,$2,$3::text::uuid,45)",
        &lease
    )
    .await
    .get::<_, bool>(0));
    tx.commit().await.unwrap();
    let skip = source.cycle(0, None).await.unwrap();
    assert_eq!(
        (skip.skipped, skip.checked, skip.updated, skip.errors),
        (1, 0, 0, 0)
    );
    let mut tx = source.worker.db.begin_read_write().await.unwrap();
    assert!(one(
        &mut tx,
        "SELECT identity_source_lease_release($1,$2,$3::text::uuid)",
        &lease
    )
    .await
    .get::<_, bool>(0));
    tx.commit().await.unwrap();

    let duplicate = [SNAPSHOTS[0]; 2];
    let error = source.cycle(0, Some(&duplicate)).await.unwrap_err();
    assert!(error == "AD immutable subject is not unique in page");
    let mut tx = reader.begin_repeatable_read_only().await.unwrap();
    assert!(one(
        &mut tx,
        "SELECT committed_cursor IS NULL AND pending_cursor IS NULL
           AND NOT EXISTS (SELECT FROM identity_source_leases WHERE source_id=s.id)
           AND NOT EXISTS (SELECT FROM identity_source_batches WHERE source_id=s.id)
           AND NOT EXISTS (SELECT FROM identity_source_inbox WHERE source_id=s.id)
           AND NOT EXISTS (SELECT FROM user_identity_links WHERE source_id=s.id)
         FROM identity_sources s WHERE s.id=$1",
        &[(&source.id, Type::INT8)]
    )
    .await
    .get::<_, bool>(0));
    tx.commit().await.unwrap();
}

async fn replay_terminal(source: &Source, receipt: &Receipt) {
    // A second fetch would produce a new batch. Retry the exact terminal
    // inbox key and finish the same batch after its lease has been released.
    let mut tx = source.worker.db.begin_read_write().await.unwrap();
    let params: [Param<'_>; 4] = [
        (&source.id, Type::INT8),
        (&source.generation, Type::INT8),
        (&receipt.batch, Type::TEXT),
        (&GUID, Type::TEXT),
    ];
    assert!(one(
        &mut tx,
        "SELECT result->>'state'='applied' AND (result->>'replayed')::boolean
           FROM identity_source_entry_apply($1,$2,$3::text::uuid,$4) AS result",
        &params
    )
    .await
    .get::<_, bool>(0));
    assert!(one(
        &mut tx,
        "SELECT result->>'state'='completed' AND (result->>'replayed')::boolean
           FROM identity_source_batch_finish($1,$2,$3::text::uuid) AS result",
        &params[..3]
    )
    .await
    .get::<_, bool>(0));
    tx.commit().await.unwrap();
}

async fn check_source_conflict(
    reader: &WorkerPool,
    mut other: Source,
    source: &Source,
    domain: i64,
    active: &Receipt,
) {
    // Even an identical GUID and address belong to a different namespace
    // here. The second instance gets no export: it must resume the first batch.
    let mut blocked = None;
    for attempt in 1..=2 {
        let page = (attempt == 1).then_some(&SNAPSHOTS[..1]);
        let error = other.cycle(0, page).await.unwrap_err();
        assert!(error.contains("blocked (BZ231)"));
        assert_eq!(
            error.starts_with("resume AD identity source batch:"),
            attempt == 2
        );
        let mut tx = reader.begin_repeatable_read_only().await.unwrap();
        let row = one(&mut tx,
            "SELECT b.batch_id::text, c.id::text, i.attempt_count
             FROM identity_sources s
             JOIN identity_source_batches b ON b.source_id=s.id AND b.state='blocked'
                AND b.applied_count=0 AND b.last_error_code='BZ231' AND b.remote_cursor=s.pending_cursor
             JOIN identity_source_inbox i ON i.source_id=s.id AND i.batch_id=b.batch_id
                AND i.state='pending' AND i.last_error_code='BZ231' AND i.immutable_subject=$2
             JOIN identity_match_candidates c ON c.source_id=s.id AND c.external_subject=i.immutable_subject
                AND c.evidence_class='soft' AND c.candidate_user_id=$3 AND c.status='pending'
             WHERE s.id=$1 AND s.last_error_code='BZ231' AND s.committed_cursor IS NULL
               AND s.pending_cursor=jsonb_build_object('usn',$4::text)
               AND NOT EXISTS (SELECT FROM identity_source_leases WHERE source_id=s.id)
               AND NOT EXISTS (SELECT FROM user_identity_links WHERE source_id=s.id)
               AND NOT EXISTS (SELECT FROM identity_link_events WHERE source_id=s.id
                      AND action IN ('source_entry_applied','source_cursor_committed'))",
            &[(&other.id, Type::INT8), (&GUID, Type::TEXT), (&active.identity.0, Type::INT8),
              (&SNAPSHOTS[0].usn.to_string(), Type::TEXT)]).await;
        tx.commit().await.unwrap();
        assert_eq!(row.get::<_, i32>(2), attempt);
        let ids: (String, String) = (row.get(0), row.get(1));
        if let Some(first) = blocked.replace(ids.clone()) {
            assert_eq!(ids, first);
        }
        assert_eq!(
            observe(reader, source, domain, FINAL_STEP, 0).await,
            *active
        );
        other.worker.instance = new_uuid();
    }
}

async fn setup_export(
    worker: &url::Url,
    clone: &str,
    domain: &str,
) -> (WorkerPool, WorkerPool, WorkerTx, i64) {
    let writer = WorkerPool::from_dsn(worker.as_str(), 1).expect("worker pool");
    let reader = WorkerPool::from_dsn(worker.as_str(), 1).expect("observation pool");
    let mut tx = writer.begin_read_write().await.unwrap();
    let mut read = reader.begin_repeatable_read_only().await.unwrap();
    let backend = "SELECT pg_backend_pid() WHERE current_database()::text=$1
                     AND current_user='setjoin_worker' AND session_user='setjoin_worker'";
    let target: [Param<'_>; 1] = [(&clone, Type::TEXT)];
    assert_ne!(
        one(&mut tx, backend, &target).await.get::<_, i32>(0),
        one(&mut read, backend, &target).await.get::<_, i32>(0)
    );
    read.commit().await.unwrap();
    let domain = one(
        &mut tx,
        "INSERT INTO domains(name,is_local) VALUES($1,true) RETURNING id",
        &[(&domain, Type::TEXT)],
    )
    .await
    .get::<_, i64>(0);
    // ARCH-003 and the conformance fixture contract require divergent IDs.
    // Both sequences increment by one in this private clone. Compare their
    // positions before provision_account allocates the real pair, including
    // on templates built without the lane's sequence offsets.
    let aligned = one(
        &mut tx,
        "SELECT nextval('public.users_id_seq') = nextval('public.mailboxes_id_seq')",
        &[],
    )
    .await
    .get::<_, bool>(0);
    if aligned {
        one(&mut tx, "SELECT nextval('public.mailboxes_id_seq')", &[]).await;
    }
    (writer, reader, tx, domain)
}

async fn control_accounts(reader: &WorkerPool, domain: i64) -> String {
    let mut tx = reader.begin_repeatable_read_only().await.unwrap();
    let row = one(
        &mut tx,
        "SELECT jsonb_agg(jsonb_build_array(u.id,u.display_name,u.enabled,u.email,
                                            m.id,m.display_name,m.email) ORDER BY u.id)::text
         FROM users u JOIN mailboxes m ON m.user_id=u.id AND m.domain_id=u.domain_id
         WHERE u.domain_id=$1 AND m.is_primary AND m.type='personal' AND m.email=u.email
         HAVING count(*)=2 AND bool_and(u.id<>m.id)
            AND bool_or(u.enabled) AND bool_or(NOT u.enabled)",
        &[(&domain, Type::INT8)],
    )
    .await;
    tx.commit().await.unwrap();
    row.get(0)
}

async fn blocked_mailbox_batch(reader: &WorkerPool, source: &Source, domain: i64) -> String {
    let mut tx = reader.begin_repeatable_read_only().await.unwrap();
    let row = one(
        &mut tx,
        "SELECT b.batch_id::text
         FROM identity_sources s
         JOIN identity_source_batches b ON b.source_id=s.id AND b.source_generation=s.generation
            AND b.state='blocked' AND b.last_error_code='23514' AND b.completed_at IS NULL
            AND b.entry_count=1 AND b.applied_count=0 AND b.quarantined_count=0
            AND b.remote_cursor=s.pending_cursor AND b.remote_cursor_digest=s.pending_cursor_digest
         JOIN identity_source_inbox i ON i.source_id=s.id AND i.batch_id=b.batch_id
            AND i.source_generation=s.generation AND i.object_key=$4 AND i.immutable_subject=$4
            AND i.state='pending' AND i.attempt_count=1 AND i.last_error_code='23514'
            AND i.applied_event_id IS NULL AND i.applied_at IS NULL
            AND i.sanitized_payload->>'email'=$5 AND i.sanitized_payload->>'cursorValue'=$6
         WHERE s.id=$1 AND s.generation=$2 AND s.state='active'
           AND s.last_error_code='23514' AND s.last_failure_at IS NOT NULL AND s.last_success_at IS NULL
           AND s.committed_cursor IS NULL AND s.committed_cursor_digest IS NULL
           AND s.pending_cursor=jsonb_build_object('usn',$6::text)
           AND (SELECT count(*) FROM identity_source_batches WHERE source_id=s.id)=1
           AND (SELECT count(*) FROM identity_source_inbox WHERE source_id=s.id)=1
           AND NOT EXISTS (SELECT FROM identity_source_leases WHERE source_id=s.id)
           AND NOT EXISTS (SELECT FROM users
                           WHERE domain_id=$3 OR email=$5 OR ad_object_guid=$4::text::uuid)
           AND NOT EXISTS (SELECT FROM mailboxes WHERE domain_id=$3 OR email=$5)
           AND NOT EXISTS (SELECT FROM user_identity_links WHERE source_id=s.id)
           AND NOT EXISTS (SELECT FROM admin_audit_log WHERE action='account_provision'
                              AND after_state->>'email'=$5)
           AND NOT EXISTS (SELECT FROM identity_link_events WHERE source_id=s.id
                              AND action IN ('source_entry_applied','source_cursor_committed'))",
        &[
            (&source.id, Type::INT8),
            (&source.generation, Type::INT8),
            (&domain, Type::INT8),
            (&GUID, Type::TEXT),
            (&MAIL, Type::TEXT),
            (&SNAPSHOTS[0].usn.to_string(), Type::TEXT),
        ],
    )
    .await;
    tx.commit().await.unwrap();
    row.get(0)
}

async fn recovered_mailbox(
    reader: &WorkerPool,
    source: &Source,
    domain: i64,
    batch: &str,
) -> (Receipt, i64) {
    let receipt = observe_attempt(reader, source, domain, 0, 0, 2).await;
    assert_eq!(receipt.batch, batch);
    let mut tx = reader.begin_repeatable_read_only().await.unwrap();
    let row = one(
        &mut tx,
        "SELECT a.id::bigint, a.target_type='user' AND a.target_id=$3 AND a.notes='ad'
                AND (a.after_state->>'mailbox_id')::bigint=$4
         FROM identity_sources s
         JOIN identity_source_batches b ON b.source_id=s.id AND b.batch_id=$2::text::uuid
         JOIN identity_source_inbox i ON i.source_id=s.id AND i.batch_id=b.batch_id
         JOIN admin_audit_log a ON a.action='account_provision' AND a.after_state->>'email'=$5
         WHERE s.id=$1 AND s.last_failure_at IS NULL AND s.pending_cursor_digest IS NULL
           AND s.committed_cursor_digest=b.remote_cursor_digest AND b.completed_at IS NOT NULL
           AND b.last_error_code IS NULL AND i.last_error_code IS NULL AND i.applied_at IS NOT NULL
           AND i.source_generation=s.generation
           AND (SELECT count(*) FROM user_identity_links WHERE source_id=s.id)=1
           AND NOT EXISTS (SELECT FROM guest_accounts WHERE user_id=$3)",
        &[
            (&source.id, Type::INT8),
            (&batch, Type::TEXT),
            (&receipt.identity.0, Type::INT8),
            (&receipt.identity.1, Type::INT8),
            (&MAIL, Type::TEXT),
        ],
    )
    .await;
    tx.commit().await.unwrap();
    assert!(row.get::<_, bool>(1), "audit must identify the AD account");
    (receipt, row.get(0))
}

async fn mailbox_fault_ddl(fixture: &Db, clone: &str, ddl: &str) {
    let client = fixture.connect().await.expect("clone fixture connection");
    client
        .query_one("SELECT 1 WHERE current_database()::text=$1", &[&clone])
        .await
        .expect("mailbox fault requires the disposable clone");
    client.batch_execute(ddl).await.expect("mailbox fault DDL");
}

pub(super) async fn mailbox_recovery(worker: url::Url, clone: String, mut owner: url::Url) {
    let domain = validate_snapshots();
    let (writer, reader, mut tx, domain) = setup_export(&worker, &clone, domain).await;
    let mut source = Source::seed(&mut tx, &writer).await;
    one(
        &mut tx,
        "SELECT 1 FROM identity_sources WHERE id=$1 AND committed_cursor IS NULL
           AND pending_cursor IS NULL",
        &[(&source.id, Type::INT8)],
    )
    .await;
    let controls = one(
        &mut tx,
        "INSERT INTO domains(name,is_local) VALUES('ad-controls.test',true) RETURNING id",
        &[],
    )
    .await
    .get(0);
    one(
        &mut tx,
        "SELECT provision_account('enabled@ad-controls.test','Enabled Control',p_create_only=>true),
                provision_account('disabled@ad-controls.test','Disabled Control',
                                  p_enabled=>false,p_create_only=>true)",
        &[],
    )
    .await;
    tx.commit().await.unwrap();
    let baseline = control_accounts(&reader, controls).await;

    // The lane connection creates the clone. Only its separate owner connection
    // may install the fault between the person insert and the provisioning audit.
    owner.set_path(&clone);
    let fixture = Db {
        dsn: owner.to_string(),
        direct: owner.into(),
        app: None,
        worker: None,
    };
    let fault = format!("ad_mailbox_{}", new_uuid().replace('-', ""));
    let install = format!(
        "ALTER TABLE public.mailboxes ADD CONSTRAINT {fault}
         CHECK (NOT (is_primary AND type='personal' AND email='member@ad-export.test'))"
    );
    mailbox_fault_ddl(&fixture, &clone, &install).await;
    let error = source.cycle(0, Some(&SNAPSHOTS[..1])).await.unwrap_err();
    assert!(error.contains("(SQLSTATE 23514)") && error.contains(&fault));
    let batch = blocked_mailbox_batch(&reader, &source, domain).await;
    assert!(error.contains(&format!("batch {batch} remains blocked with 1 pending")));
    assert_eq!(control_accounts(&reader, controls).await, baseline);

    let remove = format!("ALTER TABLE public.mailboxes DROP CONSTRAINT {fault}");
    mailbox_fault_ddl(&fixture, &clone, &remove).await;
    source.worker.instance = new_uuid();
    let report = source.cycle(0, None).await.unwrap();
    assert_eq!(
        (
            report.checked,
            report.updated,
            report.skipped,
            report.errors
        ),
        (1, 1, 0, 0)
    );
    let recovered = recovered_mailbox(&reader, &source, domain, &batch).await;
    assert_eq!(control_accounts(&reader, controls).await, baseline);
    replay_terminal(&source, &recovered.0).await;
    assert_eq!(
        recovered_mailbox(&reader, &source, domain, &batch).await,
        recovered
    );
    assert_eq!(control_accounts(&reader, controls).await, baseline);
}

pub(super) async fn exercise(worker: url::Url, clone: String, domain: &'static str) {
    let (writer, reader, mut tx, domain) = setup_export(&worker, &clone, domain).await;
    let mut source = Source::seed(&mut tx, &writer).await;
    let other = Source::seed(&mut tx, &writer).await;
    tx.commit().await.unwrap();
    check_discovery(&reader, &source).await;

    let mut previous = 0;
    let mut receipts = Vec::<Receipt>::new();
    for (step, snapshot) in SNAPSHOTS.iter().enumerate() {
        let report = source
            .cycle(previous, Some(std::slice::from_ref(snapshot)))
            .await
            .unwrap();
        assert_eq!(
            (
                report.checked,
                report.updated,
                report.skipped,
                report.errors
            ),
            (1, 1, 0, 0)
        );
        assert_eq!(report.disabled, i64::from(step == DISABLE_STEP));
        let receipt = observe(&reader, &source, domain, step, 0).await;
        if let Some(created) = receipts.first() {
            assert_eq!(receipt.identity, created.identity);
        }
        if step + 1 == DISABLE_STEP {
            // A live synthetic session makes deletion observable independently
            // of the account flag and the durable revocation watermark.
            let mut tx = writer.begin_read_write().await.unwrap();
            one(
                &mut tx,
                "INSERT INTO sessions(user_id,expires_at)
                VALUES($1,now()+interval '1 hour') RETURNING user_id",
                &[(&receipt.identity.0, Type::INT8)],
            )
            .await;
            tx.commit().await.unwrap();
            let mut read = reader.begin_repeatable_read_only().await.unwrap();
            one(
                &mut read,
                "SELECT user_id FROM sessions WHERE user_id=$1 AND expires_at>now()",
                &[(&receipt.identity.0, Type::INT8)],
            )
            .await;
            read.commit().await.unwrap();
        } else if step == DISABLE_STEP {
            replay_terminal(&source, &receipt).await;
            assert_eq!(observe(&reader, &source, domain, step, 0).await, receipt);
        } else if step > DISABLE_STEP {
            assert_eq!(receipt.revocation, receipts[DISABLE_STEP].revocation);
        }
        previous = snapshot.usn;
        receipts.push(receipt);
    }
    let active = &receipts[FINAL_STEP];
    check_source_conflict(&reader, other, &source, domain, active).await;

    // A late retry of the completed disable must not rewind reactivation.
    replay_terminal(&source, &receipts[DISABLE_STEP]).await;
    assert_eq!(
        observe(&reader, &source, domain, FINAL_STEP, 0).await,
        *active
    );

    // A replacement worker starts from the committed USN even when there
    // are no further objects. The account and profile must remain intact.
    source.worker.instance = new_uuid();
    for empty_polls in 1..=2 {
        let report = source.cycle(previous, Some(&[])).await.unwrap();
        assert_eq!(
            (
                report.checked,
                report.created,
                report.updated,
                report.disabled,
                report.skipped,
                report.errors,
            ),
            (0, 0, 0, 0, 0, 0)
        );
        assert_eq!(
            observe(&reader, &source, domain, FINAL_STEP, empty_polls).await,
            *active
        );
    }
}
