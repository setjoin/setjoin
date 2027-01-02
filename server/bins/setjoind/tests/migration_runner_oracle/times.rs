//! #19. Compare independent wire observations with the persisted mailbox.
//! The single-page trace is synthetic and makes no claim about a live source.
use super::{providers, BoxError, Db, Fx, Value, SERIAL};
use setjoin_admin_adapters::migration_cutover_verify as fidelity;
use setjoin_conformance::fixture::{self, Account};
use setjoin_mailboxes::{
    cutover_reconcile::{
        compare_delivery_fields, source_checkpoint, Attempt, DeliveryComparison, DeliveryFields,
        FieldComparison, FrozenSample, Message, Page,
    },
    write_fence::FenceScope,
};
use sha2::{Digest, Sha256};
use tokio::sync::Barrier;
use tokio_postgres::{types::Type, Client, NoTls};

pub(super) fn verify_dates(
    fx: &Fx,
    job: i64,
    row: &Value,
    received: &str,
    sent: Option<&str>,
) -> Result<(), BoxError> {
    use FieldComparison::{Different, Equal, UnverifiedBoth, UnverifiedSource};

    let scope = FenceScope {
        tenant_id: fx.b.domain,
        mailbox_id: fx.b.mailbox,
        holder_id: fx.b.user,
        run_id: job,
    };
    let delivery_id = [1; 16];
    let source = [Message {
        scope,
        delivery_id,
        message_id: "<m7@example.test>",
        sender: "alice@example.test",
        recipient: "bob@example.test",
        folder_id: fx.b.inbox,
        flags: 0,
        content_sha256: Sha256::digest(providers::fake::MAIL.as_bytes()).into(),
        attachments: &[],
    }];
    let trace = [Attempt {
        page: Page {
            scope,
            fence_epoch: 2,
            sequence: 1,
            cursor_sha256: [2; 32],
            deliveries: &[delivery_id],
            last: true,
        },
        checkpoint: 1,
        inserted: 1,
        acknowledged: true,
    }];
    let sample = FrozenSample {
        scope,
        frozen_epoch: 2,
        source_checkpoint: source_checkpoint(scope, 2, &source, &trace)
            .map_err(|e| format!("invalid source fixture {e:?}"))?,
    };
    let original = DeliveryFields {
        sample,
        delivery_id,
        sent_at: sent,
        received_at: Some(received),
        categories: None,
    };
    let actual = DeliveryFields {
        sent_at: row["sent_at"].as_str(),
        received_at: row["received_at"].as_str(),
        ..original
    };
    let check = |left, right, expected| -> Result<(), BoxError> {
        let measured = compare_delivery_fields(sample, &source, &trace, &[left], &[right])
            .map_err(|e| format!("invalid delivery observations {e:?}"))?;
        let want = DeliveryComparison {
            delivery_id,
            sent_at: expected,
            received_at: Equal,
            categories: UnverifiedBoth,
        };
        if measured != [want] {
            return Err(format!("expected {want:?}, measured {measured:?}").into());
        }
        Ok(())
    };

    // A received-only GetItem has a storage fallback, no measured send time.
    let Some(sent) = sent else {
        check(original, actual, UnverifiedSource)?;
        if actual.sent_at != actual.received_at {
            return Err("missing sent time must use the receipt instant".into());
        }
        return Ok(());
    };
    check(original, actual, Equal)?;
    let collapsed = DeliveryFields {
        sent_at: actual.received_at,
        ..actual
    };
    check(original, collapsed, Different)?;
    let unknown = DeliveryFields {
        sent_at: None,
        ..original
    };
    check(unknown, actual, UnverifiedSource)?;

    // A difference large enough for the millisecond ledger must block cutover.
    let key = "delivery-1";
    let message = fidelity::Message {
        id: key.into(),
        owner: fx.b.mailbox.to_string(),
        content_sha256: source[0].content_sha256,
        attachments: vec![],
        folder: "Inbox".into(),
        tags: Default::default(),
        received_unix_ms: received.parse::<jiff::Timestamp>()?.as_millisecond(),
        sent_unix_ms: Some(sent.parse::<jiff::Timestamp>()?.as_millisecond()),
        read: false,
        flagged: false,
    };
    let snapshot = |message| fidelity::Snapshot {
        messages: vec![message],
        unsupported: vec![],
    };
    let before = snapshot(message.clone());
    let target = fidelity::Message {
        received_unix_ms: actual
            .received_at
            .ok_or("missing receipt time")?
            .parse::<jiff::Timestamp>()?
            .as_millisecond(),
        sent_unix_ms: actual
            .sent_at
            .map(str::parse::<jiff::Timestamp>)
            .transpose()?
            .map(|t| t.as_millisecond()),
        ..message
    };
    let mapping = fidelity::Mapping::default();
    let measured = fidelity::verify_fidelity(&before, &snapshot(target.clone()), &mapping);
    if !measured.allows_cutover() {
        return Err(format!("unexpected persisted time difference {measured:?}").into());
    }
    let collapsed = snapshot(fidelity::Message {
        sent_unix_ms: Some(target.received_unix_ms),
        ..target
    });
    let diff = fidelity::verify_fidelity(&before, &collapsed, &mapping);
    if diff.allows_cutover()
        || diff.by_id.len() != 1
        || diff.by_id.get(key).map(Vec::as_slice) != Some(&[fidelity::Difference::Sent][..])
    {
        return Err(format!("unexpected sent-time ledger {diff:?}").into());
    }
    Ok(())
}

async fn worker(db: &Db) -> Result<Client, BoxError> {
    let (client, connection) = tokio_postgres::connect(db.worker_dsn(), NoTls).await?;
    tokio::spawn(connection);
    if !client
        .query_one("SELECT current_user = 'setjoin_worker'", &[])
        .await?
        .try_get::<_, bool>(0)?
    {
        return Err("expected a migration worker connection".into());
    }
    Ok(client)
}

async fn import(
    client: &Client,
    start: Option<&Barrier>,
    job: i64,
    inbox: i64,
    operation: &str,
    dates: [&str; 2],
) -> Result<(String, i64), BoxError> {
    if let Some(start) = start {
        start.wait().await;
    }
    let rows = client
        .query_typed(
            "SELECT receipt->>'outcome', (receipt->>'targetId')::bigint \
             FROM migration_apply_mail_object_v2( \
               $1,$2::text::uuid,'mail-1','v1','inbox','upsert',repeat('f',64),$3, \
               '<times@example.test>','Dates','from@example.test','','[]','[]','[]', \
               '','','body','',4,true,false,'inline', \
               $4::text::timestamptz,$5::text::timestamptz) AS result(receipt)",
            &[
                (&job, Type::INT8),
                (&operation, Type::TEXT),
                (&inbox, Type::INT8),
                (&dates[0], Type::TEXT),
                (&dates[1], Type::TEXT),
            ],
        )
        .await?;
    let [row] = rows.as_slice() else {
        return Err("expected one migration receipt".into());
    };
    Ok((row.try_get(0)?, row.try_get(1)?))
}

async fn race(db: &Db, owner: &Client, account: &Account) -> Result<(), BoxError> {
    let initial = owner
        .query_one(
            "SELECT used_bytes FROM mailboxes WHERE id=$1 AND user_id=$2",
            &[&account.mailbox, &account.user],
        )
        .await?
        .try_get::<_, i64>(0)?;
    let row = owner
        .query_one(
            "INSERT INTO migration_jobs(user_id,target_mailbox_id,source_type) \
             VALUES ($1,$2,'ews') RETURNING id,gen_random_uuid()::text",
            &[&account.user, &account.mailbox],
        )
        .await?;
    let job: i64 = row.try_get(0)?;
    let operation: String = row.try_get(1)?;
    let first = worker(db).await?;
    let second = worker(db).await?;
    first
        .query_one(
            "SELECT migration_source_bind($1,'ews','times-source',repeat('a',64))",
            &[&job],
        )
        .await?;
    let start = Barrier::new(2);
    let dates = ["2026-11-07T09:00:00Z", "2026-11-07T10:58:33.123456+02:00"];
    let (a, b) = tokio::join!(
        import(&first, Some(&start), job, account.inbox, &operation, dates),
        import(&second, Some(&start), job, account.inbox, &operation, dates)
    );
    let (a, b) = (a?, b?);
    let mut outcomes = [a.0.as_str(), b.0.as_str()];
    outcomes.sort_unstable();
    if outcomes != ["imported", "replayed"] || a.1 != b.1 {
        return Err(format!("expected one committed projection, got {a:?} and {b:?}").into());
    }
    drop((first, second));

    // The page cursor was never published. Retry the same job after reconnect.
    let resumed = worker(db).await?;
    let replay = import(
        &resumed,
        None,
        job,
        account.inbox,
        &operation,
        ["2026-11-08T09:00:00Z", "2026-11-08T08:59:00Z"],
    )
    .await?;
    if replay.0 != "replayed" || replay.1 != a.1 {
        return Err(format!("retry lost the original delivery {replay:?}").into());
    }
    let committed: bool = owner
        .query_one(
            "SELECT b.used_bytes = $3 AND m.id = $4 AND t.tag_id = $5 AND t.is_primary \
                AND m.received_at = '2026-11-07 09:00:00Z' \
                AND m.sent_at = '2026-11-07 08:58:33.123456Z' \
                AND o.operation_id = $6::text::uuid AND o.target_id = m.id AND o.state = 'completed' \
                AND s.applied_operation_id = o.operation_id AND s.source_object_id = 'mail-1' \
                AND s.target_id = m.id AND s.projection_state = 'applied' \
                AND j.resume_cursor IS NULL \
                AND NOT EXISTS (SELECT FROM migration_checkpoints WHERE job_id=j.id) \
             FROM migration_jobs j \
             JOIN mailboxes b ON b.id=j.target_mailbox_id AND b.user_id=j.user_id \
             JOIN messages m ON m.mailbox_id=b.id AND m.message_id='<times@example.test>' \
             LEFT JOIN message_tags t ON (t.message_id,t.received_at)=(m.id,m.received_at) \
             JOIN migration_object_operations o ON o.job_id=j.id \
             JOIN migration_source_objects s ON s.source_instance_id=o.source_instance_id \
             WHERE j.id=$1 AND b.id=$2",
            &[
                &job,
                &account.mailbox,
                &(initial + 4),
                &a.1,
                &account.inbox,
                &operation,
            ],
        )
        .await?
        .try_get(0)?;
    if !committed {
        return Err("retry changed the delivery, usage or cursor".into());
    }
    resumed
        .query_one(
            "SELECT migration_checkpoint_commit_v2($1,'inbox','folder:inbox', \
             'ews_sync_state','\"page-1\"',1,1)",
            &[&job],
        )
        .await?;
    let checkpoint: bool = owner
        .query_one(
            "SELECT c.committed_count=1 AND c.scope_key='inbox' AND c.cursor_kind='ews_sync_state' \
                AND c.cursor_value='\"page-1\"'::jsonb \
                AND j.resume_cursor::jsonb->'delta'->>'folder:inbox'='page-1' \
             FROM migration_checkpoints c JOIN migration_jobs j ON j.id=c.job_id \
             WHERE j.id=$1 AND j.target_mailbox_id=$2",
            &[&job, &account.mailbox],
        )
        .await?
        .try_get(0)?;
    if !checkpoint {
        return Err("resumed job did not publish its single checkpoint".into());
    }
    Ok(())
}

#[tokio::test]
async fn concurrent_import_and_retry_before_checkpoint_preserve_dates() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("migration-runner-mail-times") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "mail-times").await?;
    let result = race(&db, &owner, &account).await;
    owner
        .execute(
            "DELETE FROM migration_jobs WHERE target_mailbox_id=$1 AND user_id=$2",
            &[&account.mailbox, &account.user],
        )
        .await?;
    fixture::remove(&owner, &account).await?;
    result
}
