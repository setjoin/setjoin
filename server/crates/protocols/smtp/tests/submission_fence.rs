//! Authenticated STARTTLS, real worker transactions and disposable PostgreSQL.
//! Registration lives in submission::contract, which owns the smtp5 lock.
use crate::smtp_peer::{fixture, Peer};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::{future::BoxFuture, FutureExt};
use serde_json::json;
use setjoin_authz::principals::TxFactory;
use setjoin_conformance::harness::Db;
use setjoin_contracts::ids::ActorId;
use setjoin_pg::WorkerPool;
use setjoin_smtp::{EwsApproverKeys, RawBlobs, Submission};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use tokio::{net::TcpListener, sync::watch};
use tokio_postgres::Client;

#[path = "../../../domains/mailboxes/src/write_fence.rs"]
#[allow(dead_code)]
mod write_fence;
use write_fence::FenceScope;
#[path = "support/ews_fence.rs"]
mod ews_fence;
use ews_fence::{Proof, A, ALICE, B, BOB, CLEAN_FENCES};

const C: i64 = 9501023;
const GUEST: &str = "guest@smtp5.test";
const REMOTE: &str = "blind@outside.example";
const OK: (u16, &str) = (250, "OK");
const DEFER: (u16, &str) = (451, "4.3.0 Temporary failure, please try again later");

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Check {
    Signed,
    Refusals,
    MissingKeys,
    Rollback,
    Retry,
    Approval,
    Fanout,
    Delegation,
    RecipientCase,
    SenderCopy,
    Durability,
}

// The resolver trusts a fixture-controlled binding, never receipt data.
#[derive(Default)]
struct Keys(Mutex<Vec<FenceScope>>);
impl EwsApproverKeys for Keys {
    fn approvers(
        &self,
        tenant_id: i64,
        mailbox_id: i64,
        run_id: i64,
        holder_id: i64,
    ) -> Option<[(ActorId, [u8; 32]); 2]> {
        self.0
            .lock()
            .unwrap()
            .contains(&FenceScope {
                tenant_id,
                mailbox_id,
                run_id,
                holder_id,
            })
            .then(ews_fence::approvers)
    }
}

#[derive(Default)]
struct Storage {
    puts: AtomicUsize,
    heads: AtomicUsize,
    blobs: crate::auth_blobs::Blobs,
}
impl RawBlobs for Storage {
    fn put<'a>(&'a self, key: &'a str, data: &'a [u8]) -> BoxFuture<'a, Result<(), String>> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.blobs.put(key, data)
    }
    fn exists<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<bool, String>> {
        self.heads.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Ok(self.blobs.0.lock().unwrap().contains_key(key)) })
    }
}

struct Session<'a> {
    db: &'a Client,
    peer: Peer,
    keys: Arc<Keys>,
    storage: Arc<Storage>,
}

impl Session<'_> {
    async fn protect(&self, mailbox: i64, proof: Proof, capacity: u32) {
        let scope = ews_fence::protect(self.db, mailbox, proof, capacity).await;
        self.keys.0.lock().unwrap().push(scope);
    }

    async fn submit(&mut self, name: &str, from: &str, to: &[&str], expected: (u16, &str)) {
        self.submit_from(name, from, from, to, expected, false)
            .await;
    }

    async fn submit_from(
        &mut self,
        name: &str,
        from: &str,
        header_from: &str,
        to: &[&str],
        expected: (u16, &str),
        binary: bool,
    ) {
        let puts = self.storage.puts.load(Ordering::SeqCst);
        let heads = self.storage.heads.load(Ordering::SeqCst);
        let receipts = crate::smtp_receipts(self.db, "submission").await;
        let before = if expected != OK {
            Some(snapshot(self.db).await)
        } else {
            None
        };
        let option = if binary { " BODY=BINARYMIME" } else { "" };
        self.peer
            .send(format!("MAIL FROM:<{from}>{option}\r\n").as_bytes())
            .await;
        self.peer.reply(250, "OK").await;
        for addr in to {
            self.peer
                .send(format!("RCPT TO:<{addr}>\r\n").as_bytes())
                .await;
            self.peer.reply(250, "OK").await;
        }
        // Only the first recipient is visible. The forged header confers no authority.
        let data = format!(
            "From: <{header_from}>\r\nTo: <{}>\r\nBcc: forged@outside.example\r\n\
             Subject: {name}\r\nMessage-Id: <{name}@smtp5.test>\r\n\r\nbody\r\n",
            to[0]
        );
        if binary {
            self.peer
                .send(format!("BDAT {} LAST\r\n{data}", data.len()).as_bytes())
                .await;
        } else {
            self.peer.send(b"DATA\r\n").await;
            self.peer
                .reply(354, "Start mail input; end with <CRLF>.<CRLF>")
                .await;
            self.peer.send(format!("{data}.\r\n").as_bytes()).await;
        }
        self.peer.reply(expected.0, expected.1).await;
        assert_eq!(
            self.storage.puts.load(Ordering::SeqCst),
            puts + 1,
            "{name} PUT"
        );
        assert_eq!(
            self.storage.heads.load(Ordering::SeqCst),
            heads + usize::from(expected == OK),
            "{name} HEAD"
        );
        assert_eq!(
            crate::smtp_receipts(self.db, "submission").await,
            receipts + i64::from(expected == OK),
            "{name} receipt"
        );
        if let Some(before) = before {
            assert_eq!(
                snapshot(self.db).await,
                before,
                "partial effects for {name}"
            );
        }
    }
}

async fn snapshot(db: &Client) -> String {
    db.query_one(
        "SELECT jsonb_build_array(
          (SELECT jsonb_agg(to_jsonb(m) ORDER BY id,received_at) FROM messages m WHERE mailbox_id BETWEEN 9501021 AND 9501023),
          (SELECT jsonb_agg(jsonb_build_array(id,used_bytes,sending_sent_today,jmap_email_state) ORDER BY id)
             FROM mailboxes WHERE id BETWEEN 9501021 AND 9501023 AND domain_id=9501001),
          (SELECT jsonb_agg(to_jsonb(q) ORDER BY id) FROM outbound_queue_hot q WHERE mailbox_id BETWEEN 9501021 AND 9501023),
          (SELECT jsonb_agg(to_jsonb(q) ORDER BY id) FROM outbound_queue q WHERE mailbox_id BETWEEN 9501021 AND 9501023),
          (SELECT jsonb_agg(to_jsonb(h) ORDER BY run_id) FROM ews_cutover_heads h WHERE mailbox_id BETWEEN 9501021 AND 9501023),
          (SELECT jsonb_agg(progress ORDER BY id) FROM migration_jobs WHERE target_mailbox_id BETWEEN 9501021 AND 9501023),
          (SELECT count(*) FROM ews_target_write_journal WHERE mailbox_id BETWEEN 9501021 AND 9501023),
          (SELECT count(*) FROM webhook_publications WHERE subject_mailbox_id BETWEEN 9501021 AND 9501023),
          (SELECT count(*) FROM approval_requests WHERE requester_user_id=9501011 AND consumer_type='mail.external_send'),
          (SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id BETWEEN 9501021 AND 9501023),
          (SELECT count(*) FROM jmap_changes_journal WHERE mailbox_id BETWEEN 9501021 AND 9501023)
        )::text", &[],
    ).await.unwrap().get(0)
}

async fn copies(db: &Client, name: &str, expected: &[i64]) {
    let rows = db
        .query(
            "SELECT mailbox_id FROM messages WHERE mailbox_id BETWEEN 9501021 AND 9501023
         AND subject=$1 ORDER BY mailbox_id,id",
            &[&name],
        )
        .await
        .unwrap();
    let actual: Vec<i64> = rows.iter().map(|row| row.get(0)).collect();
    assert_eq!(actual, expected, "{name}");
}

// Independently recover SMTP object IDs from the exact partition keys. The
// set of journal entries must equal the full set of surviving protected rows.
async fn journal(db: &Client, expected: &[(i64, i64)]) {
    let rows = db.query(
        "SELECT h.mailbox_id,h.journal_sequence,
           h.version_sha256=ews_fence_bytes(j.progress#>'{ewsFenceV2,version,sha256}',32)
           AND h.journal_sha256=ews_fence_bytes(j.progress#>'{ewsFenceV2,checkpoint,head,sha256}',32)
           AND j.progress->>'copied'='7'
           AND h.journal_sha256=(SELECT head_sha256 FROM ews_target_write_journal w
               WHERE w.mailbox_id=h.mailbox_id AND w.run_id=h.run_id AND w.sequence=h.journal_sequence)
         FROM ews_cutover_heads h JOIN migration_jobs j ON j.id=h.run_id AND j.user_id=h.holder_id
           AND j.target_mailbox_id=h.mailbox_id
         WHERE h.tenant_id=9501001 AND h.mailbox_id BETWEEN 9501021 AND 9501023 ORDER BY h.mailbox_id",
        &[],
    ).await.unwrap();
    let heads: Vec<(i64, i64)> = rows
        .iter()
        .map(|row| {
            assert!(
                row.get::<_, bool>(2),
                "protected checkpoint and journal tail diverged"
            );
            (row.get(0), row.get(1))
        })
        .collect();
    assert_eq!(heads, expected);
    let ledgers = db.query(
        "SELECT w.mailbox_id,w.sequence,w.message_id,
            w.protocol='smtp' AND w.before_sha256 IS NULL AND octet_length(w.after_sha256)=32
            AND w.tenant_id=9501001 AND w.authority_epoch=8 AND w.holder_id=mb.user_id
            AND w.after_sha256=sha256(convert_to('setjoin.smtp.message/v1','UTF8')||decode('00','hex')
              ||sha256(record_send(m))
              ||(SELECT int8send(count(*))||coalesce(string_agg(sha256(record_send(t)),''::bytea ORDER BY t.tag_id),''::bytea)
                 FROM message_tags t JOIN tags g ON g.id=t.tag_id AND g.mailbox_id=m.mailbox_id
                 WHERE t.message_id=m.id AND t.received_at=m.received_at)
              ||(SELECT int8send(count(*))||coalesce(string_agg(sha256(record_send(a)),''::bytea ORDER BY a.id),''::bytea)
                 FROM message_attachments a WHERE a.message_id=m.id AND a.received_at=m.received_at))
            AND uuid_send(w.object_id)=substring(sha256(convert_to('setjoin.smtp.locator/v1','UTF8')
                ||decode('00','hex')||int8send(w.mailbox_id)||int8send(w.message_id)
                ||timestamptz_send(w.received_at)) FROM 1 FOR 16)
         FROM ews_target_write_journal w JOIN mailboxes mb ON mb.id=w.mailbox_id AND mb.domain_id=w.tenant_id
         JOIN messages m ON m.mailbox_id=w.mailbox_id AND m.id=w.message_id AND m.received_at=w.received_at
         WHERE w.mailbox_id BETWEEN 9501021 AND 9501023 ORDER BY w.mailbox_id,w.sequence",&[],
    ).await.unwrap();
    let survivors = db.query(
        "SELECT m.mailbox_id,row_number() OVER (PARTITION BY m.mailbox_id ORDER BY m.id,m.received_at),
              m.id,w.sequence IS NOT NULL
         FROM messages m JOIN ews_cutover_heads h ON h.mailbox_id=m.mailbox_id
         LEFT JOIN ews_target_write_journal w ON w.run_id=h.run_id AND w.mailbox_id=m.mailbox_id
            AND w.message_id=m.id AND w.received_at=m.received_at
         WHERE m.mailbox_id BETWEEN 9501021 AND 9501023 ORDER BY m.mailbox_id,m.id,m.received_at",&[],
    ).await.unwrap();
    assert_eq!(
        ledgers.len() as i64,
        expected.iter().map(|(_, n)| n).sum::<i64>()
    );
    assert_eq!(ledgers.len(), survivors.len());
    for (entry, copy) in ledgers.iter().zip(survivors) {
        assert!(
            entry.get::<_, bool>(3) && copy.get::<_, bool>(3),
            "invalid Create or unmatched partition"
        );
        for index in 0..3 {
            assert_eq!(entry.get::<_, i64>(index), copy.get::<_, i64>(index));
        }
    }
}

#[path = "support/transaction_writer.rs"]
mod transaction_writer;

async fn clean_backend(pool: &WorkerPool) -> i32 {
    let mut tx = pool
        .begin_read_committed_write_bounded(std::time::Duration::from_secs(10))
        .await
        .unwrap();
    let rows = tx
        .query(
            "SELECT pg_backend_pid(),current_user='setjoin_worker'
           AND NULLIF(current_setting('app.smtp_submission_verified',true),'') IS NULL
           AND NULLIF(current_setting('app.smtp_submission_transfer',true),'') IS NULL
           AND NULLIF(current_setting('app.smtp_submission_reservation',true),'') IS NULL
           AND NULLIF(current_setting('app.smtp_submission_creates',true),'') IS NULL",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].get::<_, bool>(1),
        "worker identity or local handoff leaked"
    );
    tx.rollback().await.unwrap();
    rows[0].get(0)
}

async fn app_denials(db: &Db) {
    let app = db.connect_command().await.unwrap();
    let role = app
        .query_one("SELECT current_user::text", &[])
        .await
        .unwrap();
    assert_eq!(role.get::<_, &str>(0), "setjoin_app");
    for statement in [
        "SELECT run_id FROM public.ews_cutover_heads WHERE mailbox_id=9501021",
        "SELECT run_id FROM public.ews_target_write_journal WHERE mailbox_id=9501021",
        "SELECT public.smtp_submission_plan(9501011,9501021,'alice@smtp5.test','owner',jsonb_build_array('bob@smtp5.test'))",
        "SELECT public.smtp_submission_reserve(9501011,9501021,'alice@smtp5.test','owner',jsonb_build_array('bob@smtp5.test'),'app')",
        "SELECT public.smtp_submission_assert_target(9501001,9501021)",
    ] {
        let error = app.query(statement, &[]).await.expect_err("worker-only SMTP surface");
        assert_eq!(
            error.code(),
            Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE),
            "{statement}"
        );
    }
}

async fn signed(session: &mut Session<'_>, pool: &WorkerPool) {
    session.protect(A, Proof::Valid, 2).await;
    session.protect(B, Proof::Valid, 2).await;
    let pid = clean_backend(pool).await;
    // A second protected wrapper dispatch in the same transaction cannot
    // borrow the proof from the first dispatch, even with all locks held.
    session
        .db
        .batch_execute(
            "CREATE FUNCTION public.smtp36_check_consumed() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF NULLIF(current_setting('app.smtp_submission_verified',true),'') IS NOT NULL THEN
             RAISE EXCEPTION 'unconsumed SMTP verification';
           END IF;
           BEGIN
             PERFORM * FROM public.smtp_submission_send(9501011,9501021,'second','<second>',
               'alice@smtp5.test','[]','[]','[]','second',NULL,NULL,'body',NULL,4,false,NULL,
               jsonb_build_array('bob@smtp5.test'));
             RAISE EXCEPTION 'second protected dispatch admitted';
           EXCEPTION WHEN serialization_failure THEN
             IF SQLERRM<>'SMTP submission requires EWS verification' THEN RAISE; END IF;
           END;
           RETURN NEW;
         END $$;
         CREATE TRIGGER smtp36_check_consumed BEFORE INSERT ON public.rust_operation_receipts
           FOR EACH ROW WHEN (NEW.family='smtp' AND NEW.command='submission')
           EXECUTE FUNCTION public.smtp36_check_consumed();",
        )
        .await
        .unwrap();
    for (name, count) in [("first", 1), ("replay", 2)] {
        session.submit(name, ALICE, &[BOB, GUEST, REMOTE], OK).await;
        copies(session.db, name, &[A, B, C]).await;
        journal(session.db, &[(A, count), (B, count)]).await;
        assert_eq!(clean_backend(pool).await, pid);
        let row=session.db.query_one(
            "SELECT q.rcpt_addrs=ARRAY['blind@outside.example'] AND q.from_addr='alice@smtp5.test'
               AND m.bcc_addrs=jsonb_build_array(jsonb_build_object('email','guest@smtp5.test'),
                                                 jsonb_build_object('email','blind@outside.example'))
               AND (SELECT count(*) FROM webhook_publications w WHERE w.subject_mailbox_id=m.mailbox_id
                    AND w.event_id LIKE 'mail-sent-'||m.id||'-%')=3
               AND NOT EXISTS (SELECT FROM messages r WHERE r.mailbox_id IN (9501022,9501023)
                   AND r.message_id=m.message_id AND r.bcc_addrs IS DISTINCT FROM '[]'::jsonb)
             FROM messages m JOIN outbound_queue_hot q ON q.mailbox_id=m.mailbox_id AND q.message_pk=m.id
             WHERE m.mailbox_id=9501021 AND m.subject=$1", &[&name],
        ).await.unwrap();
        assert!(
            row.get::<_, bool>(0),
            "recipient visibility, queue or publication mismatch"
        );
    }
    session
        .submit("full", ALICE, &[BOB, GUEST, REMOTE], DEFER)
        .await;
    assert_eq!(clean_backend(pool).await, pid);
}

async fn refusals(session: &mut Session<'_>) {
    for proof in [
        Proof::Frozen,
        Proof::MissingHead,
        Proof::StaleVersion,
        Proof::BadSignature,
        Proof::Expired,
        Proof::MissingDigest,
        Proof::SequenceOverflow,
        Proof::NoSmtp,
    ] {
        session.protect(B, proof, 4).await;
        session
            .submit(
                &format!("reject-{proof:?}"),
                ALICE,
                &[GUEST, BOB, REMOTE],
                DEFER,
            )
            .await;
        session.db.batch_execute(CLEAN_FENCES).await.unwrap();
    }
    // A positive control on this same connection excludes generic 451s.
    session.protect(B, Proof::Valid, 4).await;
    session
        .submit("recipient", ALICE, &[GUEST, BOB, REMOTE], OK)
        .await;
    copies(session.db, "recipient", &[A, B, C]).await;
    journal(session.db, &[(B, 1)]).await;
}

// Sequences intentionally survive a rolled-back attempt. Counting committed
// effects alone cannot detect a replay that was rolled back a second time.
const ATTEMPTS: &str = "
    CREATE SEQUENCE public.smtp36_attempts;
    GRANT USAGE ON SEQUENCE public.smtp36_attempts TO setjoin_worker;";

async fn attempts(db: &Client, expected: i64) {
    let row = db
        .query_one(
            "SELECT is_called,last_value FROM public.smtp36_attempts",
            &[],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0), "fault seam was not reached");
    assert_eq!(
        row.get::<_, i64>(1),
        expected,
        "unexpected number of attempts"
    );
    db.batch_execute("ALTER SEQUENCE public.smtp36_attempts RESTART WITH 1")
        .await
        .unwrap();
}

async fn rollback(session: &mut Session<'_>, pool: &WorkerPool) {
    session.protect(A, Proof::Valid, 4).await;
    session.protect(B, Proof::Valid, 4).await;
    let pid = clean_backend(pool).await;
    session.db.batch_execute(ATTEMPTS).await.unwrap();
    session
        .db
        .batch_execute(
            "CREATE FUNCTION public.smtp36_append_error() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF EXISTS (SELECT FROM public.ews_target_write_journal
               WHERE mailbox_id=9501021 AND tenant_id=9501001 AND sequence=1) THEN
             PERFORM nextval('public.smtp36_attempts');
           END IF;
           RAISE EXCEPTION 'journal append rejected';
         END $$;
         CREATE TRIGGER smtp36_append_error BEFORE INSERT ON public.ews_target_write_journal
         FOR EACH ROW WHEN (NEW.mailbox_id=9501022) EXECUTE FUNCTION public.smtp36_append_error();",
        )
        .await
        .unwrap();
    session
        .submit("late-error", ALICE, &[GUEST, BOB, REMOTE], DEFER)
        .await;
    attempts(session.db, 1).await;
    assert_eq!(clean_backend(pool).await, pid);
    session
        .db
        .batch_execute(
            "DROP TRIGGER smtp36_append_error ON public.ews_target_write_journal;
         CREATE FUNCTION public.smtp36_drop_capture() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF jsonb_array_length(current_setting('app.smtp_submission_creates')::jsonb)=2 THEN
             PERFORM nextval('public.smtp36_attempts');
           END IF;
           PERFORM set_config('app.smtp_submission_creates','[]',true);
           RETURN NEW;
         END $$;
         CREATE TRIGGER smtp36_drop_capture BEFORE INSERT ON public.webhook_publications
         FOR EACH ROW WHEN (NEW.subject_mailbox_id=9501021 AND NEW.event_type='mail.sent')
         EXECUTE FUNCTION public.smtp36_drop_capture();",
        )
        .await
        .unwrap();
    session
        .submit("missing-locators", ALICE, &[BOB], DEFER)
        .await;
    attempts(session.db, 1).await;
    session
        .db
        .batch_execute(
            "DROP TRIGGER smtp36_drop_capture ON public.webhook_publications;
         UPDATE mailboxes SET quota_bytes=1 WHERE id=9501022 AND user_id=9501012;",
        )
        .await
        .unwrap();
    session
        .submit(
            "over-quota",
            ALICE,
            &[GUEST, BOB, REMOTE],
            (552, "5.2.2 Mailbox full"),
        )
        .await;
    assert_eq!(clean_backend(pool).await, pid);
    session
        .db
        .batch_execute(
            "UPDATE mailboxes SET quota_bytes=1048576 WHERE id=9501022 AND user_id=9501012;",
        )
        .await
        .unwrap();
    session
        .submit("clean", ALICE, &[GUEST, BOB, REMOTE], OK)
        .await;
    journal(session.db, &[(A, 1), (B, 1)]).await;
}

async fn retry(session: &mut Session<'_>) {
    session.protect(A, Proof::Valid, 6).await;
    session.db.batch_execute(ATTEMPTS).await.unwrap();
    session
        .db
        .batch_execute(
            "CREATE FUNCTION public.smtp36_fault() RETURNS trigger LANGUAGE plpgsql AS $$
         DECLARE n bigint := nextval('public.smtp36_attempts');
         BEGIN
           IF NEW.subject='locked' THEN RAISE lock_not_available;
           ELSIF NEW.subject='deadlock-always' OR (NEW.subject='deadlock-once' AND n=1) THEN
             RAISE deadlock_detected;
           ELSIF NEW.subject='changed-always' OR (NEW.subject='changed-once' AND n=1) THEN
             RAISE serialization_failure;
           END IF;
           RETURN NEW;
         END $$;
         CREATE TRIGGER smtp36_fault BEFORE INSERT ON public.messages
           FOR EACH ROW WHEN (NEW.mailbox_id=9501022) EXECUTE FUNCTION public.smtp36_fault();",
        )
        .await
        .unwrap();
    for (name, reply, n) in [
        ("deadlock-once", OK, 2),
        ("deadlock-always", DEFER, 2),
        ("changed-once", OK, 2),
        ("changed-always", DEFER, 2),
        ("locked", DEFER, 1),
    ] {
        let binary = name.starts_with("deadlock-");
        session
            .submit_from(name, ALICE, ALICE, &[BOB, REMOTE], reply, binary)
            .await;
        attempts(session.db, n).await;
        if reply == OK {
            copies(session.db, name, &[A, B]).await;
            let row = session
                .db
                .query_one(
                    "SELECT q.requires_binarymime FROM outbound_queue_hot q
                     JOIN messages m ON m.mailbox_id=q.mailbox_id AND m.id=q.message_pk
                     WHERE q.mailbox_id=9501021 AND m.subject=$1",
                    &[&name],
                )
                .await
                .unwrap();
            assert_eq!(row.get::<_, bool>(0), binary);
        }
    }
    session
        .db
        .batch_execute(
            "DROP TRIGGER smtp36_fault ON public.messages;
         CREATE FUNCTION public.smtp36_receipt_error() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF nextval('public.smtp36_attempts')=1 THEN RAISE deadlock_detected; END IF;
           RETURN NEW;
         END $$;
         CREATE TRIGGER smtp36_receipt_error BEFORE INSERT ON public.rust_operation_receipts
           FOR EACH ROW WHEN (NEW.family='smtp' AND NEW.command='submission')
           EXECUTE FUNCTION public.smtp36_receipt_error();",
        )
        .await
        .unwrap();
    session
        .submit(
            "receipt",
            ALICE,
            &[BOB, REMOTE],
            (554, "5.3.0 Internal error"),
        )
        .await;
    attempts(session.db, 1).await;
    journal(session.db, &[(A, 2)]).await;
    let counts=session.db.query_one(
        "SELECT sending_sent_today,
           (SELECT count(*) FROM outbound_queue_hot WHERE mailbox_id=9501021),
           (SELECT count(*) FROM webhook_publications WHERE subject_mailbox_id=9501021 AND event_type='mail.sent')
         FROM mailboxes WHERE id=9501021 AND user_id=9501011", &[],
    ).await.unwrap();
    assert_eq!(counts.get::<_, i32>(0), 2);
    assert_eq!(counts.get::<_, i64>(1), 2);
    assert_eq!(counts.get::<_, i64>(2), 4);
}

async fn enable_review(db: &Client) {
    db.batch_execute(
        r#"CREATE TEMP TABLE smtp36_flags AS SELECT key,enabled FROM feature_toggles WHERE key='approval.mail_external';
           UPDATE feature_toggles SET enabled=true WHERE key='approval.mail_external';
           INSERT INTO approval_policies(consumer_type,name,priority,conditions,requires_approval,approver_spec)
             VALUES ('mail.external_send','smtp36-hold',1,'{"external":true}',true,
                     '{"kind":"named","user_id":9501012}');"#,
    ).await.unwrap();
}

async fn approval(session: &mut Session<'_>, pool: &WorkerPool) {
    session.protect(A, Proof::Valid, 4).await;
    session.protect(B, Proof::Valid, 4).await;
    enable_review(session.db).await;
    // A new row from our own transaction still needs the exact time and
    // the authorized mailbox. Both failures must undo the pending request.
    session.db.batch_execute(
        "CREATE FUNCTION public.smtp36_wrong_hold() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF NEW.payload->>'p_message_id'='<stale-hold@smtp5.test>' THEN
             NEW.created_at := NEW.created_at - interval '1 microsecond';
           ELSE
             NEW.payload := jsonb_set(NEW.payload,'{p_mailbox_id}','9501022'::jsonb);
           END IF;
           RETURN NEW;
         END $$;
         CREATE TRIGGER smtp36_wrong_hold BEFORE INSERT ON public.approval_requests
           FOR EACH ROW WHEN (NEW.requester_user_id=9501011 AND NEW.consumer_type='mail.external_send')
           EXECUTE FUNCTION public.smtp36_wrong_hold();",
    ).await.unwrap();
    for name in ["stale-hold", "foreign-hold"] {
        session.submit(name, ALICE, &[BOB, REMOTE], DEFER).await;
    }
    session
        .db
        .batch_execute(
            "DROP TRIGGER smtp36_wrong_hold ON public.approval_requests;
         DROP FUNCTION public.smtp36_wrong_hold();",
        )
        .await
        .unwrap();
    session.submit("held", ALICE, &[BOB, REMOTE], OK).await;
    let row=session.db.query_one(
        "SELECT id,payload->>'p_raw_ref',
            payload->'p_cc_addrs'='[]' AND payload->'p_webhook_envelope_rcpts'=jsonb_build_array('bob@smtp5.test','blind@outside.example')
            AND NOT EXISTS (SELECT FROM messages WHERE mailbox_id IN (9501021,9501022))
            AND NOT EXISTS (SELECT FROM outbound_queue_hot WHERE mailbox_id=9501021)
            AND NOT EXISTS (SELECT FROM outbound_queue WHERE mailbox_id=9501021)
            AND NOT EXISTS (SELECT FROM webhook_publications WHERE subject_mailbox_id=9501021)
            AND NOT EXISTS (SELECT FROM ews_target_write_journal WHERE mailbox_id IN (9501021,9501022))
            AND (SELECT count(*) FROM ews_cutover_heads WHERE mailbox_id IN (9501021,9501022)
                 AND journal_sequence=0 AND journal_sha256 IS NOT NULL)=2
         FROM approval_requests WHERE requester_user_id=9501011 AND status='pending'
            AND consumer_type='mail.external_send' AND payload->>'p_message_id'='<held@smtp5.test>'", &[],
    ).await.unwrap();
    assert!(
        row.get::<_, bool>(2),
        "approval must not hand off any recipient or advance a head"
    );
    let request: i64 = row.get(0);
    let raw_ref: &str = row.get(1);
    let before = snapshot(session.db).await;
    for (busy, code, message) in [
        (true, "55P03", "SMTP publication busy"),
        (false, "40001", "SMTP submission requires EWS verification"),
    ] {
        if busy {
            session.db.batch_execute("BEGIN").await.unwrap();
            session
                .db
                .query_one(
                    "SELECT pg_advisory_xact_lock(public.blob_gc_lock_key($1))",
                    &[&raw_ref],
                )
                .await
                .unwrap();
        }
        let mut tx = pool
            .begin_read_committed_write_bounded_with(
                std::time::Duration::from_secs(10),
                None,
                Some(std::time::Duration::from_secs(2)),
            )
            .await
            .unwrap();
        let result = tx
            .query(
                "SELECT public.mail_external_approval_decide($1,9501012,'approve','fixture')",
                &[(&request, setjoin_pg::Type::INT8)],
            )
            .await;
        tx.rollback().await.unwrap();
        if busy {
            session.db.batch_execute("ROLLBACK").await.unwrap();
        }
        let err = result.expect_err("approval must defer");
        assert_eq!(err.sqlstate.as_deref(), Some(code));
        assert_eq!(err.message, message);
        let row=session.db.query_one(
            "SELECT status,decided_by_user_id IS NULL FROM approval_requests WHERE requester_user_id=9501011 AND id=$1",
            &[&request],
        ).await.unwrap();
        assert_eq!(row.get::<_, &str>(0), "pending");
        assert!(row.get::<_, bool>(1));
        assert_eq!(snapshot(session.db).await, before);
    }
}

async fn fanout(session: &mut Session<'_>, pool: &WorkerPool) {
    session.protect(A, Proof::Valid, 16).await;
    session.protect(B, Proof::Valid, 16).await;
    session.db.batch_execute(
        "UPDATE aliases SET bcc_send='guest@smtp5.test' WHERE mailbox_id=9501021 AND email='alias@smtp5.test';
         UPDATE domains SET catch_all_mailbox_id=9501022 WHERE id=9501001 AND name='smtp5.test';
         INSERT INTO vacation_settings(mailbox_id,enabled,subject,body_text)
           VALUES (9501022,true,'vacation','automatic');"
    ).await.unwrap();
    session
        .submit("routed", "alias@smtp5.test", &["catch@smtp5.test"], OK)
        .await;
    copies(session.db, "routed", &[A, B, C]).await;
    copies(session.db, "vacation", &[A, B]).await;
    journal(session.db, &[(A, 2), (B, 2)]).await;
    session
        .db
        .batch_execute(
            r#"DELETE FROM vacation_settings WHERE mailbox_id=9501022;
           UPDATE domains SET catch_all_mailbox_id=NULL WHERE id=9501001 AND name='smtp5.test';
           INSERT INTO rules(mailbox_id,name,enabled,run_on,is_transport_rule,conditions,actions)
             VALUES (NULL,'smtp36-redirect',true,'server',true,
               '[{"field":"subject","op":"contains","value":"reroute"}]',
               '[{"type":"redirect","params":{"address":"bob@smtp5.test"}}]'),
             (9501022,'smtp36-discard',true,'server',false,
               '[{"field":"subject","op":"contains","value":"discard"}]','[{"type":"discard"}]');"#,
        )
        .await
        .unwrap();
    session.submit("reroute", ALICE, &[GUEST], OK).await;
    copies(session.db, "reroute", &[A, B]).await;
    session.submit("discard", ALICE, &[BOB], OK).await;
    copies(session.db, "discard", &[A]).await;
    journal(session.db, &[(A, 4), (B, 3)]).await;
    transaction_writer::discarded_copies(session, pool).await;
    journal(session.db, &[(A, 4), (B, 3)]).await;
    session
        .db
        .batch_execute(
            "WITH g AS (INSERT INTO distribution_groups(mailbox_id) VALUES(9501023) RETURNING id)
         INSERT INTO distribution_group_members(group_id,mailbox_id)
           SELECT id,member FROM g CROSS JOIN (VALUES(9501021),(9501022)) m(member);
         UPDATE mailboxes SET quota_bytes=used_bytes WHERE id=9501022 AND user_id=9501012;",
        )
        .await
        .unwrap();
    // Alice gets her Sent and her group member copy. Only the over-quota
    // member may be skipped and its journal remains unchanged.
    session.submit("group", ALICE, &[GUEST], OK).await;
    copies(session.db, "group", &[A, A]).await;
    journal(session.db, &[(A, 6), (B, 3)]).await;
    // Exercise the exception boundary after a live member has already
    // accepted a copy. Only the missing/over-quota classes may be skipped.
    session
        .db
        .batch_execute(
            "UPDATE mailboxes SET quota_bytes=1048576 WHERE id=9501022 AND user_id=9501012;
         CREATE FUNCTION public.smtp36_fault() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF NEW.subject='missing' THEN RAISE EXCEPTION 'missing' USING ERRCODE='BZ007'; END IF;
           RAISE lock_not_available;
         END $$;
         CREATE TRIGGER smtp36_fault BEFORE INSERT ON public.messages
           FOR EACH ROW WHEN (NEW.mailbox_id=9501022) EXECUTE FUNCTION public.smtp36_fault();",
        )
        .await
        .unwrap();
    session.submit("missing", ALICE, &[GUEST], OK).await;
    copies(session.db, "missing", &[A, A]).await;
    session.submit("group-busy", ALICE, &[GUEST], DEFER).await;
    journal(session.db, &[(A, 8), (B, 3)]).await;
    inbound_vacation(session, pool).await;
}

// Exercise the independent inbound verifier against the same two signed
// histories. A forged author points at a group while MAIL FROM is an alias.
async fn inbound_vacation(session: &Session<'_>, pool: &WorkerPool) {
    let _serial = crate::session::SERIAL.lock().await;
    session.db.batch_execute(ATTEMPTS).await.unwrap();
    session.db.batch_execute(
        "DROP TRIGGER smtp36_fault ON public.messages;
         INSERT INTO aliases(mailbox_id,domain_id,email) VALUES (9501021,9501001,'reply@smtp5.test');
         INSERT INTO vacation_settings(mailbox_id,enabled,subject,body_text)
           VALUES (9501022,true,'inbound-vacation','one automatic response'),
                  (9501021,true,'must-not-recurse','no second message');
         CREATE OR REPLACE FUNCTION public.smtp36_fault() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           PERFORM nextval('public.smtp36_attempts');
           NEW.raw_ref := 'internal://vacation-reply';
           RETURN NEW;
         END $$;
         CREATE TRIGGER smtp36_fault BEFORE INSERT ON public.messages
           FOR EACH ROW WHEN (NEW.mailbox_id=9501021 AND NEW.subject='inbound-vacation')
           EXECUTE FUNCTION public.smtp36_fault();"
    ).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let inbound = setjoin_smtp::Server::new()
        .with_database(pool.clone())
        .with_ews_approver_keys(session.keys.clone())
        .with_delivery_features(setjoin_smtp::DeliveryFeatures {
            vacation: true,
            ..Default::default()
        })
        .with_blob_store(session.storage.clone());
    let task = tokio::spawn(Arc::new(inbound).serve(listener, rx));
    let outcome = std::panic::AssertUnwindSafe(async {
        let before = snapshot(session.db).await;
        let receipts = crate::smtp_receipts(session.db, "inbound").await;
        let mut peer = Peer::connect(addr).await;
        peer.reply(220, "mailserver ESMTP").await;
        peer.send(b"EHLO inbound.test\r\n").await;
        peer.ehlo(None).await;
        for expected in [DEFER, OK] {
            peer.send(b"MAIL FROM:<reply@smtp5.test>\r\nRCPT TO:<bob@smtp5.test>\r\nDATA\r\n")
                .await;
            peer.reply(250, "OK").await;
            peer.reply(250, "OK").await;
            peer.reply(354, "Start mail input; end with <CRLF>.<CRLF>")
                .await;
            peer.send(
                b"From: guest@smtp5.test\r\nSender: other@example.test\r\n\
                       Subject: original-inbound\r\nMessage-ID: <incoming@test>\r\n\r\nHi\r\n.\r\n",
            )
            .await;
            peer.reply(expected.0, expected.1).await;
            if expected == DEFER {
                attempts(session.db, 2).await;
                assert_eq!(snapshot(session.db).await, before);
                assert_eq!(crate::smtp_receipts(session.db, "inbound").await, receipts);
                assert!(!session
                    .db
                    .query_one(
                        "SELECT EXISTS(SELECT FROM vacation_replies WHERE mailbox_id=9501022
                      AND sender_email='reply@smtp5.test')",
                        &[]
                    )
                    .await
                    .unwrap()
                    .get::<_, bool>(0));
                session
                    .db
                    .batch_execute("DROP TRIGGER smtp36_fault ON public.messages")
                    .await
                    .unwrap();
            }
        }
        peer.send(b"QUIT\r\n").await;
        peer.reply(221, "Bye").await;
        peer.closed().await;
        assert_eq!(
            crate::smtp_receipts(session.db, "inbound").await,
            receipts + 1
        );
        copies(session.db, "original-inbound", &[B]).await;
        copies(session.db, "inbound-vacation", &[A, B]).await;
        copies(session.db, "must-not-recurse", &[]).await;
        journal(session.db, &[(A, 9), (B, 5)]).await;
    })
    .catch_unwind()
    .await;
    let _ = stop.send(true);
    task.await.unwrap().unwrap();
    if let Err(err) = outcome {
        std::panic::resume_unwind(err)
    }
}

async fn grant_send_as(db: &Client) {
    db.batch_execute(
        "INSERT INTO mailbox_delegates(mailbox_id,user_id,permission,granted_by)
           VALUES (9501022,9501011,'send_as',9501012);
         WITH g AS (INSERT INTO admin_role_groups(name,permissions,domain_scope)
             VALUES ('smtp36-sharing',ARRAY['sharing.manage'],9501001) RETURNING id)
         INSERT INTO admin_role_assignments(user_id,role_group_id) SELECT 9501012,id FROM g;",
    )
    .await
    .unwrap();
}

async fn sent_copy_policy(pool: &WorkerPool, name: &str) {
    let patch = json!({
        "policy":name,
        "messageCopyForSentAsEnabled":true,
        "messageCopyForSendOnBehalfEnabled":true
    })
    .to_string();
    let mut tx = pool
        .begin_read_committed_write_bounded(std::time::Duration::from_secs(10))
        .await
        .unwrap();
    tx.query(
        "SELECT public.mail_delegation_policy_set(9501012,9501022,$1,'smtp36 fixture')",
        &[(&patch, setjoin_pg::Type::TEXT)],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn delegation(session: &mut Session<'_>, pool: &WorkerPool) {
    session.protect(A, Proof::Valid, 4).await;
    session.protect(B, Proof::Valid, 4).await;
    grant_send_as(session.db).await;
    for (name, expected) in [
        ("both", &[A, B, C][..]),
        ("shared_only", &[B, C]),
        ("delegate_only", &[A, C]),
    ] {
        sent_copy_policy(pool, name).await;
        session.submit(name, BOB, &[GUEST, REMOTE], OK).await;
        copies(session.db, name, expected).await;
        let canonical = if name == "delegate_only" { A } else { B };
        let row = session
            .db
            .query_one(
                "SELECT q.mailbox_id,q.from_addr,q.rcpt_addrs FROM outbound_queue_hot q
              JOIN messages m ON m.id=q.message_pk AND m.mailbox_id=q.mailbox_id
             WHERE q.mailbox_id IN (9501021,9501022) AND m.subject=$1",
                &[&name],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, i64>(0), canonical);
        assert_eq!(row.get::<_, &str>(1), BOB);
        assert_eq!(row.get::<_, Vec<String>>(2), [REMOTE]);
    }
    journal(session.db, &[(A, 2), (B, 2)]).await;
}

// RFC 5321 section 2.4. The server can fold a local mailbox name but cannot
// assume that a remote domain delivers Alice and alice to the same mailbox.
async fn recipient_case(session: &mut Session<'_>, pool: &WorkerPool) {
    grant_send_as(session.db).await;
    sent_copy_policy(pool, "both").await;
    for (name, from, mailbox, expected) in [
        ("case-owner", ALICE, A, &[A, C][..]),
        ("case-delegated", BOB, B, &[A, B, C]),
    ] {
        session
            .submit(
                name,
                from,
                &[
                    "A@X.test",
                    "a@x.TEST",
                    "A@x.test",
                    GUEST,
                    "GUEST@SMTP5.TEST",
                ],
                OK,
            )
            .await;
        copies(session.db, name, expected).await;
        let row = session
            .db
            .query_one(
                "SELECT q.rcpt_addrs, m.to_addrs=jsonb_build_array(jsonb_build_object('email','A@x.test'))
                   AND m.cc_addrs='[]' AND m.bcc_addrs=jsonb_build_array(
                     jsonb_build_object('email','a@x.test'),jsonb_build_object('email','guest@smtp5.test'))
                   AND EXISTS (SELECT FROM messages r WHERE r.mailbox_id=9501023 AND r.subject=$1
                     AND r.to_addrs=m.to_addrs AND r.cc_addrs='[]' AND r.bcc_addrs='[]')
                 FROM outbound_queue_hot q JOIN messages m ON m.id=q.message_pk AND m.mailbox_id=q.mailbox_id
                 WHERE q.mailbox_id=$2 AND q.from_addr=$3 AND q.raw_ref=m.raw_ref AND m.subject=$1",
                &[&name, &mailbox, &from],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, Vec<String>>(0), ["A@x.test", "a@x.test"]);
        assert!(row.get::<_, bool>(1), "wrong header visibility for {name}");
    }
}

async fn sender_copy(session: &mut Session<'_>, pool: &WorkerPool) {
    grant_send_as(session.db).await;
    sent_copy_policy(pool, "both").await;
    session
        .db
        .batch_execute(
            "INSERT INTO mailbox_delegates(mailbox_id,user_id,permission,granted_by)
           VALUES (9501022,9501011,'send_on_behalf',9501012);
         INSERT INTO aliases(mailbox_id,domain_id,email,bcc_send)
           VALUES(9501022,9501001,'staff@smtp5.test','guest@smtp5.test');
         UPDATE aliases SET bcc_send='Archive@X.TEST'
           WHERE mailbox_id=9501021 AND email='alias@smtp5.test';",
        )
        .await
        .unwrap();
    session
        .submit("archive-as", "staff@smtp5.test", &[REMOTE], OK)
        .await;
    copies(session.db, "archive-as", &[A, B, C]).await;

    // The only external address is now the personal alias's archive.
    // The receipt belongs to DATA, even when a later transaction releases it.
    enable_review(session.db).await;
    session
        .submit_from(
            "archive-behalf",
            "alias@smtp5.test",
            BOB,
            &[GUEST],
            OK,
            false,
        )
        .await;
    copies(session.db, "archive-behalf", &[]).await;
    let held = session.db.query_one(
        "SELECT id,payload#>>'{evidence,sender_alias,target}'='Archive@x.test'
           AND payload->'p_webhook_envelope_rcpts'=jsonb_build_array('guest@smtp5.test')
           AND NOT EXISTS (SELECT FROM outbound_queue_hot WHERE mailbox_id IN (9501021,9501022)
                           AND message_id='<archive-behalf@smtp5.test>')
           AND (SELECT count(*) FROM rust_operation_receipts r WHERE r.family='smtp'
                AND r.command='submission' AND r.xmin=a.xmin)=1
         FROM approval_requests a WHERE requester_user_id=9501011 AND consumer_type='mail.external_send'
           AND status='pending' AND payload->>'p_message_id'='<archive-behalf@smtp5.test>'",
        &[],
    ).await.unwrap();
    assert!(held.get::<_, bool>(1));
    let request: i64 = held.get(0);
    let receipts = crate::smtp_receipts(session.db, "submission").await;
    let mut tx = pool
        .begin_read_committed_write_bounded(std::time::Duration::from_secs(10))
        .await
        .unwrap();
    let rows = tx
        .query(
            "SELECT public.mail_external_approval_decide($1,9501012,'approve','fixture')='applied'",
            &[(&request, setjoin_pg::Type::INT8)],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].get::<_, bool>(0));
    tx.commit().await.unwrap();
    assert_eq!(
        crate::smtp_receipts(session.db, "submission").await,
        receipts
    );
    copies(session.db, "archive-behalf", &[A, B, C]).await;
    for (name, selector, visible, blind, queued) in [
        ("archive-as", "staff@smtp5.test", REMOTE, GUEST, REMOTE),
        (
            "archive-behalf",
            "alias@smtp5.test",
            GUEST,
            "Archive@x.test",
            "Archive@x.test",
        ),
    ] {
        let row = session.db.query_one(
            "SELECT q.raw_ref,q.rcpt_addrs,
                m.to_addrs=jsonb_build_array(jsonb_build_object('email',$3::text))
                AND m.cc_addrs='[]' AND m.bcc_addrs=jsonb_build_array(jsonb_build_object('email',$4::text))
                AND EXISTS (SELECT FROM messages r WHERE r.mailbox_id=9501023 AND r.raw_ref=q.raw_ref
                  AND r.to_addrs=m.to_addrs AND r.cc_addrs='[]' AND r.bcc_addrs='[]')
                AND (SELECT count(*)=1 AND bool_and(w.payload->>'to'=$3) FROM webhook_publications w
                  WHERE w.subject_mailbox_id=9501022 AND w.event_id LIKE 'mail-sent-'||m.id||'-%')
             FROM outbound_queue_hot q JOIN messages m ON m.id=q.message_pk AND m.mailbox_id=q.mailbox_id
             WHERE q.mailbox_id=9501022 AND m.subject=$1 AND q.from_addr=$2 AND q.raw_ref=m.raw_ref",
            &[&name,&selector,&visible,&blind],
        ).await.unwrap();
        assert_eq!(row.get::<_, Vec<String>>(1), [queued]);
        assert!(row.get::<_, bool>(2), "blind address visibility for {name}");
        let key: &str = row.get(0);
        let raw = STANDARD
            .decode(&session.storage.blobs.0.lock().unwrap()[key])
            .unwrap();
        let wire = String::from_utf8(raw).unwrap();
        assert!(wire.contains(&format!("To: <{visible}>\r\n")));
        assert!(!wire.to_ascii_lowercase().contains("bcc:"));
        assert!(!wire
            .to_ascii_lowercase()
            .contains(&blind.to_ascii_lowercase()));
        if name == "archive-behalf" {
            assert!(wire.starts_with(&format!("From: <{BOB}>\r\nSender: <{ALICE}>\r\n")));
        }
    }
}

const CRASH_ENV: &str = "SETJOIN_SMTP_CRASH_PHASE";

// Regular runs exercise a complete DATA-to-queue handoff. In the isolated
// crash lane, submit leaves the acknowledged work pending. The external PG
// owner performs an immediate stop/start before invoking recover. Rust never
// issues cluster control or regards a second read on the same boot as proof.
async fn check_durability_settings(pool: &WorkerPool) {
    assert_eq!(std::env::var("REQUIRE_DB").as_deref(), Ok("1"));
    let mut tx = pool
        .begin_read_committed_write_bounded(std::time::Duration::from_secs(10))
        .await
        .unwrap();
    let rows = tx
        .query(
            "SELECT current_setting('fsync')='on' AND current_setting('synchronous_commit')='on'
           AND current_user='setjoin_worker' AND NOT pg_is_in_recovery()",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].get::<_, bool>(0),
        "crash proof requires a durable primary and dedicated worker"
    );
    tx.rollback().await.unwrap();
}

async fn queued(db: &Client, restarted: bool) {
    let row = db.query_one(
        "SELECT q.id,q.rcpt_addrs,q.queued_at<pg_postmaster_start_time(),
            q.status='pending' AND q.attempt_count=0 AND q.from_addr='alice@smtp5.test'
            AND q.raw_ref=m.raw_ref AND q.message_id=m.message_id AND m.submission_handed_off
            AND q.raw_ref ~ '^blobs/[0-9a-f]{64}$'
            AND (SELECT count(*) FROM rust_operation_receipts r
                 WHERE r.family='smtp' AND r.command='submission' AND r.xmin=q.xmin)=1
            AND (SELECT count(*) FROM webhook_publications w WHERE w.subject_mailbox_id=q.mailbox_id
                 AND w.event_id LIKE 'mail-sent-'||m.id||'-%')=2
            AND (SELECT count(*) FROM outbound_queue_hot WHERE mailbox_id=q.mailbox_id)=1
            AND NOT EXISTS(SELECT FROM outbound_queue WHERE mailbox_id=q.mailbox_id)
            AND (SELECT count(*) FROM messages WHERE mailbox_id=q.mailbox_id AND message_id=q.message_id)=1
         FROM outbound_queue_hot q JOIN messages m ON m.id=q.message_pk AND m.mailbox_id=q.mailbox_id
         WHERE q.mailbox_id=9501021 AND q.message_id='<durable@smtp5.test>'", &[],
    ).await.expect("one acknowledged queue row and its exact Sent copy");
    assert!(row.get::<_, i64>(0) > 0);
    assert_eq!(
        row.get::<_, Vec<String>>(1),
        ["first@outside.example", REMOTE]
    );
    assert_eq!(
        row.get::<_, bool>(2),
        restarted,
        "postmaster restart evidence"
    );
    assert!(row.get::<_, bool>(3), "lost or duplicated SMTP handoff");
}

async fn cleanup(db: &Client) {
    db.batch_execute(
        "DROP TRIGGER IF EXISTS smtp36_check_consumed ON public.rust_operation_receipts;
         DROP TRIGGER IF EXISTS smtp36_receipt_error ON public.rust_operation_receipts;
         DROP TRIGGER IF EXISTS smtp36_fault ON public.messages;
         DROP TRIGGER IF EXISTS smtp36_append_error ON public.ews_target_write_journal;
         DROP TRIGGER IF EXISTS smtp36_drop_capture ON public.webhook_publications;
         DROP FUNCTION IF EXISTS public.smtp36_drop_capture();
         DROP FUNCTION IF EXISTS public.smtp36_check_consumed();
         DROP FUNCTION IF EXISTS public.smtp36_receipt_error();
         DROP FUNCTION IF EXISTS public.smtp36_fault();
         DROP FUNCTION IF EXISTS public.smtp36_append_error();
         DROP SEQUENCE IF EXISTS public.smtp36_attempts;
         DROP TRIGGER IF EXISTS smtp36_stale_delta ON public.jmap_changes_journal;
         DROP FUNCTION IF EXISTS public.smtp36_stale_delta();
         DROP TRIGGER IF EXISTS smtp36_wrong_hold ON public.approval_requests;
         DROP FUNCTION IF EXISTS public.smtp36_wrong_hold();
         DELETE FROM public.rules WHERE (mailbox_id IS NULL AND is_transport_rule AND name IN ('smtp36-redirect','smtp36-discard-sent'))
             OR (mailbox_id=9501022 AND name='smtp36-discard');
         DELETE FROM public.distribution_groups WHERE mailbox_id=9501023;
         DELETE FROM public.admin_role_assignments a USING public.admin_role_groups g
          WHERE a.role_group_id=g.id AND g.domain_scope=9501001 AND g.name='smtp36-sharing' AND a.user_id=9501012;
         DELETE FROM public.admin_role_groups WHERE domain_scope=9501001 AND name='smtp36-sharing';
         DELETE FROM public.mailbox_delegates WHERE mailbox_id=9501022 AND user_id=9501011;
         DELETE FROM public.message_trace WHERE details->>'mailbox_id' IN ('9501021','9501022','9501023');
         DO $$
         BEGIN
           IF to_regclass('pg_temp.smtp36_flags') IS NOT NULL THEN
             DELETE FROM notify_intents WHERE channel IN ('approval_created','approval_decided')
               AND (payload::jsonb->>'request_id')::bigint IN (SELECT id FROM approval_requests
                 WHERE requester_user_id=9501011 AND consumer_type='mail.external_send');
             DELETE FROM approval_requests WHERE requester_user_id=9501011 AND consumer_type='mail.external_send';
             DELETE FROM approval_policies WHERE consumer_type='mail.external_send' AND name='smtp36-hold';
             UPDATE feature_toggles ft SET enabled=f.enabled FROM pg_temp.smtp36_flags f WHERE ft.key=f.key;
           END IF;
         END $$;",
    ).await.unwrap();
    db.batch_execute(CLEAN_FENCES).await.unwrap();
    db.batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
}

pub(crate) async fn run(db: &Db, factory: TxFactory, check: Check) {
    let owner = db.connect().await.unwrap();
    let pool = WorkerPool::from_dsn(db.worker_dsn(), 1).unwrap();
    let phase = if check == Check::Durability {
        std::env::var(CRASH_ENV).ok()
    } else {
        None
    };
    if let Some(phase) = phase.as_deref() {
        check_durability_settings(&pool).await;
        match phase {
            "submit" => (),
            "recover" => {
                // Never reset or reseed before reading the crashed handoff.
                queued(&owner, true).await;
                cleanup(&owner).await;
                return;
            }
            _ => panic!("unknown {CRASH_ENV} phase"),
        }
    }
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-seed.sql"))
        .await
        .unwrap();
    let keys = Arc::new(Keys::default());
    let storage = Arc::new(Storage::default());
    let mut server = Submission::new(pool.clone())
        .with_tx_factory(factory)
        .with_blob_store(storage.clone())
        .with_starttls_files(fixture("server.pem"), fixture("server.p8"))
        .unwrap();
    if check != Check::MissingKeys {
        server = server.with_ews_approver_keys(keys.clone());
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    let outcome = std::panic::AssertUnwindSafe(async {
        let mut peer = Peer::submission(addr, "AUTH LOGIN PLAIN").await;
        let login = STANDARD.encode("\0alice@smtp5.test\0IMAP1-correct-password!");
        peer.send(format!("AUTH PLAIN {login}\r\n").as_bytes())
            .await;
        peer.reply(235, "Authentication successful").await;
        let mut session = Session {
            db: &owner,
            peer,
            keys,
            storage,
        };
        match check {
            Check::Signed => {
                signed(&mut session, &pool).await;
                app_denials(db).await;
            }
            Check::Refusals => refusals(&mut session).await,
            Check::MissingKeys => {
                session.protect(A, Proof::Valid, 2).await;
                session
                    .submit("no-keys", ALICE, &[GUEST, REMOTE], DEFER)
                    .await;
            }
            Check::Rollback => rollback(&mut session, &pool).await,
            Check::Retry => retry(&mut session).await,
            Check::Approval => approval(&mut session, &pool).await,
            Check::Fanout => fanout(&mut session, &pool).await,
            Check::Delegation => delegation(&mut session, &pool).await,
            Check::RecipientCase => recipient_case(&mut session, &pool).await,
            Check::SenderCopy => sender_copy(&mut session, &pool).await,
            Check::Durability => {
                session
                    .submit("durable", ALICE, &["first@outside.example", REMOTE], OK)
                    .await;
                queued(&owner, false).await;
            }
        }
        session.peer.send(b"QUIT\r\n").await;
        session.peer.reply(221, "Bye").await;
        session.peer.closed().await;
    })
    .catch_unwind()
    .await;
    let _ = stop.send(true);
    let stopped = task.await;
    if outcome.is_err() || phase.as_deref() != Some("submit") {
        cleanup(&owner).await;
    }
    stopped.unwrap().unwrap();
    if let Err(err) = outcome {
        std::panic::resume_unwind(err);
    }
}
