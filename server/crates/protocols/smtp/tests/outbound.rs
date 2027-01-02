//! Real queue ticks against a loopback SMTP peer and persisted attempts.
use crate::{commit::CommitCut, support};
use support::replay;
#[path = "outbound_vacation.rs"]
mod vacation;

#[tokio::test]
async fn a_second_tick_does_not_duplicate_delivery() {
    replay(
        include_str!("../oracle/outbound-requests.json"),
        "all-delivered-repeat",
    )
    .await
}

#[tokio::test]
async fn partial_delivery_names_the_accepted_recipient() {
    replay(
        include_str!("../oracle/outbound-partial-requests.json"),
        "partial-first-rejected",
    )
    .await
}

#[tokio::test]
async fn successful_mx_fallback_preserves_the_failed_recipient_diagnostic() {
    let mut cases: serde_json::Value =
        serde_json::from_str(include_str!("../oracle/outbound-partial-requests.json")).unwrap();
    cases[0]["mx"]["dest.test"] = serde_json::json!(["first.dest.test.", "mx.dest.test."]);
    cases[0]["replies"]["first.dest.test."] = serde_json::json!("450 unavailable");
    replay(&cases.to_string(), "partial-first-rejected").await;
}

#[tokio::test]
async fn failed_recipients_retry_and_bounce_on_schedule() {
    let corpus = include_str!("../oracle/outbound-retry-requests.json");
    for case in support::cases(corpus, 7) {
        replay(corpus, case["name"].as_str().unwrap()).await
    }
}

#[tokio::test]
async fn invalid_inputs_data_failures_and_mx_fallback() {
    let corpus = include_str!("../oracle/outbound-errors-requests.json");
    for case in support::cases(corpus, 12) {
        replay(corpus, case["name"].as_str().unwrap()).await
    }
}

#[tokio::test]
async fn starttls_capabilities_and_admin_policy() {
    let corpus = include_str!("../oracle/outbound-tls-requests.json");
    for case in support::cases(corpus, 6) {
        replay(corpus, case["name"].as_str().unwrap()).await
    }
}

#[tokio::test]
async fn oldest_ten_due_queue_items_deliver_concurrently() {
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        replay(
            include_str!("../oracle/outbound-batch-requests.json"),
            "oldest-ten-concurrent",
        ),
    )
    .await
    .expect("ten deliveries must reach the peer together");
}

#[tokio::test]
async fn envelope_controls_are_rejected_before_any_mail_command() {
    let corpus = include_str!("../oracle/outbound-envelope-requests.json");
    for case in support::cases(corpus, 3) {
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            replay(corpus, case["name"].as_str().unwrap()),
        )
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn timeouts_defer_only_before_the_message_body() {
    let corpus = include_str!("../oracle/outbound-timeout-requests.json");
    for case in support::cases(corpus, 4) {
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            replay(corpus, case["name"].as_str().unwrap()),
        )
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn queue_and_trace_commit_together_across_connection_loss() {
    let corpus = include_str!("../oracle/outbound-db-fault-requests.json");
    for case in support::cases(corpus, 4) {
        replay(corpus, case["name"].as_str().unwrap()).await
    }
}

#[tokio::test]
async fn future_queue_backlog_notifies_administrators() {
    replay(
        include_str!("../oracle/outbound-backlog-requests.json"),
        "future-backlog-alert",
    )
    .await
}

#[tokio::test]
async fn observer_rejects_missing_attempt_wrong_recipient_double_attempt_and_missing_trace() {
    use futures_util::FutureExt;
    let corpus = include_str!("../oracle/outbound-requests.json");
    for (table, action, body) in [
        ("delivery_attempts", "INSERT", "RETURN NULL;"),
        ("delivery_attempts", "INSERT", "NEW.recipient_email='wrong@dest.test'; RETURN NEW;"),
        ("outbound_queue", "UPDATE", "IF NEW.status='delivered' THEN NEW.attempt_count=NEW.attempt_count+1; END IF; RETURN NEW;"),
        ("message_trace", "INSERT", "RETURN NULL;"),
    ] {
        replay(corpus, "all-delivered-repeat").await;
        let install = format!("CREATE FUNCTION public.test_smtp_observation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN {body} END $$; CREATE TRIGGER test_smtp_observation BEFORE {action} ON {table} FOR EACH ROW EXECUTE FUNCTION public.test_smtp_observation();");
        let result = std::panic::AssertUnwindSafe(support::replay_with_db_fault(corpus, "all-delivered-repeat", &install)).catch_unwind().await;
        let panic = result.expect_err("observer accepted a changed worker effect");
        let message = panic.downcast_ref::<String>().map(String::as_str).or_else(||panic.downcast_ref::<&str>().copied()).unwrap_or("");
        assert!(message.contains("committed effects"), "a transport/setup error is not an observation mismatch: {message}");
    }
}

/// #278 item 1: partial delivery records the accepted recipient, narrows `rcpt_addrs`
/// to ONLY the remaining failed recipient, and never duplicates the already-delivered
/// recipient on the subsequent retry tick.
#[tokio::test]
async fn partial_delivery_narrows_rcpt_addrs_and_retries_only_failed_recipient() {
    partial_delivery(Settlement::Normal).await;
}

#[tokio::test]
async fn lost_settlement_commit_never_repeats_an_accepted_recipient() {
    for cut in [CommitCut::BeforeCommit, CommitCut::AfterCommit] {
        partial_delivery(Settlement::Cut(cut)).await;
    }
}

#[tokio::test]
async fn declared_binary_retries_only_the_unaccepted_recipient_across_commit_loss() {
    for scenario in [
        Settlement::Cut(CommitCut::BeforeCommit),
        Settlement::Cut(CommitCut::AfterCommit),
        Settlement::Unavailable,
    ] {
        partial_delivery_with_mode(scenario, true).await;
    }
}

#[tokio::test]
async fn unresolved_settlement_cannot_authorize_a_retry() {
    partial_delivery(Settlement::Unavailable).await;
}

#[tokio::test]
async fn concurrent_ticks_can_only_claim_the_same_queue_version_once() {
    partial_delivery(Settlement::Concurrent).await;
}

#[tokio::test]
async fn refused_settlement_retains_checkpoints_without_an_orphan_receipt_or_trace() {
    let mut cases = support::cases(include_str!("../oracle/outbound-requests.json"), 1);
    let case = &mut cases[0];
    case["name"] = "receipt-commit-refused".into();
    case["sql"] = format!(
        "{} {}",
        case["sql"].as_str().unwrap(),
        "
        REVOKE SELECT ON public.rust_operation_receipts FROM setjoin_worker;
        CREATE FUNCTION public.smtp_refuse_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'synthetic private diagnostic' USING ERRCODE='23514'; END $$;
        CREATE CONSTRAINT TRIGGER smtp_refuse_receipt AFTER INSERT ON public.rust_operation_receipts
          DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.family='smtp')
          EXECUTE FUNCTION public.smtp_refuse_receipt();
    "
    )
    .into();
    case["teardown_sql"] = "
        DROP TRIGGER smtp_refuse_receipt ON public.rust_operation_receipts;
        DROP FUNCTION public.smtp_refuse_receipt();
        GRANT SELECT ON public.rust_operation_receipts TO setjoin_worker;
    "
    .into();
    replay(
        &serde_json::to_string(&cases).unwrap(),
        "receipt-commit-refused",
    )
    .await;
}

#[derive(Clone, Copy, PartialEq)]
enum Settlement {
    Normal,
    Concurrent,
    Cut(CommitCut),
    Unavailable,
    RefusedTwice,
}

#[tokio::test]
async fn partial_acceptance_survives_two_local_commit_refusals() {
    partial_delivery(Settlement::RefusedTwice).await;
}

async fn partial_delivery(scenario: Settlement) {
    partial_delivery_with_mode(scenario, false).await;
}

async fn partial_delivery_with_mode(scenario: Settlement, binary: bool) {
    use futures_util::future::BoxFuture;
    use setjoin_pg::WorkerPool;
    use setjoin_smtp::outbound::{Network, OutboundWorker, RawSource};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::{TcpListener, TcpStream},
    };

    let _serial = support::SERIAL.lock().await;
    let db = setjoin_conformance::harness::Db::for_case("smtp3-partial-narrow")
        .expect("partial settlement requires a test database");
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/outbound-cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(
            "INSERT INTO folders(id,mailbox_id,name,path,role) VALUES (9350021,9348021,'Sent','Sent','sent');\
             INSERT INTO messages(id,mailbox_id,folder_id,thread_id,message_id,received_at,subject,from_addr,raw_ref) \
               VALUES (9350001,9348021,9350021,'thread-partial','<partial@smtp3.test>',now(),'Partial','sender@smtp3.test','fixture');",
        )
        .await
        .unwrap();

    let raw = if binary {
        "From: sender@smtp3.test\r\nSubject: partial\r\n\r\nleft\n.right"
    } else {
        "From: sender@smtp3.test\r\nSubject: partial\r\n\r\nbody\r\n"
    };
    owner
        .execute(
            "INSERT INTO outbound_queue(id,message_id,from_addr,rcpt_addrs,raw_ref,attempt_count,
                                        mailbox_id,message_pk,requires_binarymime)
             VALUES (9350011,'<partial@smtp3.test>','sender@smtp3.test',
                     ARRAY['one@dest.test','two@dest.test'],$1,0,9348021,9350001,$2)",
            &[&raw, &binary],
        )
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_rcpts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let one_attempts = Arc::new(AtomicUsize::new(0));
    let frames = Arc::new(AtomicUsize::new(0));
    let frame_count = frames.clone();
    let seen_clone = seen_rcpts.clone();
    let one_clone = one_attempts.clone();
    let server = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let seen = seen_clone.clone();
            let one_count = one_clone.clone();
            let frames = frame_count.clone();
            tokio::spawn(async move {
                let mut io = BufReader::new(socket);
                let _ = io.write_all(b"220 fake ready\r\n").await;
                let mut line = String::new();
                while matches!(io.read_line(&mut line).await, Ok(n) if n > 0) {
                    let cmd = line.trim_end_matches(['\r', '\n']).to_owned();
                    line.clear();
                    if cmd.starts_with("EHLO ") {
                        let ehlo: &[u8] = if binary {
                            b"250-fake\r\n250-CHUNKING\r\n250 BINARYMIME\r\n"
                        } else {
                            b"250-fake\r\n250 PIPELINING\r\n"
                        };
                        let _ = io.write_all(ehlo).await;
                    } else if binary && cmd.starts_with("MAIL FROM:") {
                        if cmd != "MAIL FROM:<sender@smtp3.test> BODY=BINARYMIME" {
                            return;
                        }
                        let _ = io.write_all(b"250 ok\r\n").await;
                    } else if cmd.starts_with("RCPT TO:") {
                        seen.lock().unwrap().push(cmd.clone());
                        if cmd == "RCPT TO:<one@dest.test>"
                            && one_count.fetch_add(1, Ordering::SeqCst) == 0
                        {
                            let _ = io.write_all(b"450 try again later\r\n").await;
                        } else {
                            let _ = io.write_all(b"250 ok\r\n").await;
                        }
                    } else if binary && cmd.starts_with("BDAT ") {
                        let mut body = vec![0; raw.len()];
                        if cmd != format!("BDAT {} LAST", raw.len())
                            || io.read_exact(&mut body).await.is_err()
                            || body != raw.as_bytes()
                        {
                            return;
                        }
                        frames.fetch_add(1, Ordering::SeqCst);
                        let _ = io.write_all(b"250 queued\r\n").await;
                    } else if cmd == "DATA" && !binary {
                        let _ = io.write_all(b"354 go\r\n").await;
                        let mut part = Vec::new();
                        while matches!(io.read_until(b'\n', &mut part).await, Ok(n) if n > 0) {
                            let done = part == b".\r\n";
                            part.clear();
                            if done {
                                break;
                            }
                        }
                        let _ = io.write_all(b"250 queued\r\n").await;
                    } else {
                        let _ = io.write_all(b"250 ok\r\n").await;
                    }
                }
            });
        }
    });

    struct StaticNet(std::net::SocketAddr);
    impl Network for StaticNet {
        fn mx<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
            Box::pin(async { Ok(vec!["mx.dest.test.".into()]) })
        }
        fn connect<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<TcpStream, String>> {
            let addr = self.0;
            Box::pin(async move { TcpStream::connect(addr).await.map_err(|e| e.to_string()) })
        }
    }
    struct NoRaw;
    impl RawSource for NoRaw {
        fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            Box::pin(async { Err("inline".into()) })
        }
    }

    let lookup_available = scenario != Settlement::Unavailable;
    let cut = match scenario {
        Settlement::Unavailable => Some(CommitCut::BeforeCommit),
        Settlement::Cut(cut) => Some(cut),
        _ => None,
    };
    let proxy = if let Some(cut) = cut {
        Some(crate::faults::proxy(db.worker_dsn(), cut, true).await)
    } else {
        None
    };
    let dsn = proxy
        .as_ref()
        .map_or_else(|| db.worker_dsn(), |p| p.0.as_str());
    let worker = Arc::new(OutboundWorker::new(
        WorkerPool::from_dsn(dsn, if proxy.is_none() { 2 } else { 1 }).unwrap(),
        Arc::new(NoRaw),
        Arc::new(StaticNet(addr)),
        "fixture.local".into(),
    ));
    let before = crate::smtp_receipts(&owner, "outbound").await;
    if !lookup_available {
        owner
            .batch_execute("REVOKE SELECT ON public.rust_operation_receipts FROM setjoin_worker")
            .await
            .unwrap();
    }
    if scenario == Settlement::RefusedTwice {
        // Sequence increments survive the two rolled-back transactions.
        owner.batch_execute("
            CREATE SEQUENCE smtp_local_attempt;
            CREATE FUNCTION smtp_refuse_twice() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
              IF nextval('smtp_local_attempt') <= 2 THEN
                RAISE EXCEPTION 'settlement refused' USING ERRCODE='23514';
              END IF;
              RETURN NEW;
            END $$;
            CREATE CONSTRAINT TRIGGER smtp_refuse_twice AFTER INSERT ON rust_operation_receipts
              DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.family='smtp' AND NEW.command='outbound')
              EXECUTE FUNCTION smtp_refuse_twice();
            GRANT USAGE ON SEQUENCE smtp_local_attempt TO setjoin_worker;
        ").await.unwrap();
    }
    // Tick 1: one@dest.test fails (450), two@dest.test succeeds (250).
    if scenario == Settlement::Concurrent {
        // Keep both workers behind the same row lock until each has read
        // the original pending envelope.
        owner
            .batch_execute("BEGIN; SELECT FROM outbound_queue WHERE id=9350011 FOR UPDATE")
            .await
            .unwrap();
        let contender = Arc::new(OutboundWorker::new(
            WorkerPool::from_dsn(db.worker_dsn(), 1).unwrap(),
            Arc::new(NoRaw),
            Arc::new(StaticNet(addr)),
            "competitor.local".into(),
        ));
        let tasks = [worker.clone(), contender]
            .map(|worker| tokio::spawn(async move { worker.tick().await }));
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let waiting: i64 = owner
                    .query_one(
                        "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()
                       AND usename='setjoin_worker' AND wait_event_type='Lock'",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if waiting >= 2 {
                    break;
                }
                owner
                    .batch_execute("SELECT pg_stat_clear_snapshot()")
                    .await
                    .unwrap();
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("two pending queue claimants");
        owner.batch_execute("COMMIT").await.unwrap();
        for task in tasks {
            task.await.unwrap().unwrap();
        }
    } else {
        worker.tick().await.unwrap();
    }
    if !lookup_available {
        owner
            .batch_execute("GRANT SELECT ON public.rust_operation_receipts TO setjoin_worker")
            .await
            .unwrap();
    }
    if scenario == Settlement::RefusedTwice {
        let attempts: i64 = owner
            .query_one("SELECT last_value FROM smtp_local_attempt", &[])
            .await
            .unwrap()
            .get(0);
        owner
            .batch_execute(
                "DROP TRIGGER smtp_refuse_twice ON rust_operation_receipts;
            DROP FUNCTION smtp_refuse_twice(); DROP SEQUENCE smtp_local_attempt",
            )
            .await
            .unwrap();
        assert_eq!(attempts, 3);
    }
    if let Some((_, _, _, count)) = &proxy {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while count.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the wire cut must intercept settlement COMMIT");
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }
    if !lookup_available {
        worker.tick().await.unwrap();
        let row = owner
            .query_one(
                "SELECT status, rcpt_addrs, attempt_count FROM outbound_queue WHERE id=9350011",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            row.get::<_, String>(0),
            "sending",
            "stay unconfirmed until recovery"
        );
        assert_eq!(row.get::<_, i32>(2), 0);
        assert_eq!(
            row.get::<_, Vec<String>>(1),
            ["one@dest.test", "two@dest.test"]
        );
        assert_eq!(crate::smtp_receipts(&owner, "outbound").await, before);
        assert_eq!(seen_rcpts.lock().unwrap().len(), 2);
        owner
            .batch_execute(
                "UPDATE smtp_outbound_claims SET claimed_at=now()-interval '6 minutes',
                lease_until=now()-interval '1 second' WHERE queue_id=9350011",
            )
            .await
            .unwrap();
        worker.tick().await.unwrap();
        assert_eq!(seen_rcpts.lock().unwrap().len(), 2, "recovery is local");
    }
    let row = owner
        .query_one(
            "SELECT status, rcpt_addrs, attempt_count, last_error, requires_binarymime
             FROM outbound_queue WHERE id=9350011 AND mailbox_id=9348021",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "deferred");
    assert_eq!(row.get::<_, Vec<String>>(1), vec!["one@dest.test"]);
    assert_eq!(row.get::<_, i32>(2), 1);
    assert_eq!(row.get::<_, bool>(4), binary);
    assert_eq!(frames.load(Ordering::SeqCst), usize::from(binary));
    let reason = row.get::<_, String>(3);
    if lookup_available {
        assert!(reason.starts_with("partial delivery (1/2 failed): "));
    } else {
        assert_eq!(reason, "SMTP worker interrupted during delivery");
    }

    assert_eq!(
        crate::smtp_receipts(&owner, "outbound").await - before,
        1,
        "the first confirmed recipient has a committed settlement"
    );
    // Make row due immediately and run tick 2.
    owner
        .execute(
            "UPDATE outbound_queue SET next_attempt_at = now() - interval '1 minute' WHERE id=9350011",
            &[],
        )
        .await
        .unwrap();
    worker.tick().await.unwrap();
    worker.close().await;
    server.abort();
    if let Some((_, stop, task, _)) = proxy {
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    let row2 = owner
        .query_one(
            "SELECT status, rcpt_addrs, requires_binarymime, attempt_count,
                NOT EXISTS (SELECT FROM smtp_outbound_claims c WHERE c.queue_id=q.id)
             FROM outbound_queue q WHERE q.id=9350011 AND q.mailbox_id=9348021",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row2.get::<_, String>(0), "delivered");
    assert_eq!(row2.get::<_, Vec<String>>(1), vec!["one@dest.test"]);
    assert_eq!(row2.get::<_, bool>(2), binary);
    assert_eq!(row2.get::<_, i32>(3), 2);
    assert!(row2.get::<_, bool>(4));
    assert_eq!(frames.load(Ordering::SeqCst), 2 * usize::from(binary));

    assert_eq!(
        crate::smtp_receipts(&owner, "outbound").await - before,
        2,
        "the remaining recipient settles under a new attempt identity"
    );
    let seen = seen_rcpts.lock().unwrap().clone();
    assert_eq!(
        seen.iter()
            .filter(|r| r.as_str() == "RCPT TO:<two@dest.test>")
            .count(),
        1,
        "already-accepted recipient must not be re-delivered on retry: {seen:?}"
    );
    assert_eq!(
        seen.iter()
            .filter(|r| r.as_str() == "RCPT TO:<one@dest.test>")
            .count(),
        2,
        "failed recipient must be retried on tick 2: {seen:?}"
    );

    owner
        .batch_execute(include_str!("../oracle/outbound-cleanup.sql"))
        .await
        .unwrap();
}

#[test]
fn data_frame_preserves_line_boundaries_and_escapes_initial_dots() {
    use setjoin_smtp::mail_auth::outbound_data_frame;
    for (raw, wire) in [
        ("", ".\r\n"),
        ("abc", "abc\r\n.\r\n"),
        ("abc\r\n", "abc\r\n.\r\n"),
        ("abc\r\n\r\n", "abc\r\n\r\n.\r\n"),
        (".abc\n.\r..end", "..abc\r\n..\r\n...end\r\n.\r\n"),
    ] {
        assert_eq!(
            outbound_data_frame(raw.as_bytes()),
            wire.as_bytes(),
            "DATA framing of {raw:?}"
        );
    }
}

#[tokio::test]
async fn envelope_timeouts_preserve_the_failure_stage() {
    let mut input =
        support::cases(include_str!("../oracle/outbound-timeout-requests.json"), 4).remove(0);
    for stage in ["mail", "rcpt"] {
        let name = format!("timeout-{stage}");
        input["name"] = name.clone().into();
        input["hang_at"] = stage.into();
        let corpus = serde_json::to_string(&[&input]).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), replay(&corpus, &name))
            .await
            .unwrap();
    }
}
