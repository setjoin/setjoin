//! Scheduling and cancellation observed by a real silent MX socket.
use futures_util::future::BoxFuture;
use setjoin_pg::WorkerPool;
use setjoin_smtp::outbound::{Network, OutboundWorker, RawSource};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
struct Peer(std::net::SocketAddr);
impl Network for Peer {
    fn mx<'a>(&'a self, _domain: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async { Ok(vec!["localhost.".into()]) })
    }
    fn connect<'a>(&'a self, _host: &'a str) -> BoxFuture<'a, Result<TcpStream, String>> {
        Box::pin(async move { TcpStream::connect(self.0).await.map_err(|e| e.to_string()) })
    }
}
struct InlineOnly;
impl RawSource for InlineOnly {
    fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async { panic!("fixture raw_ref is inline") })
    }
}
#[tokio::test]
async fn worker_waits_for_its_first_tick_and_cancellation_closes_a_silent_mx() {
    let _serial = SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-lifecycle") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/outbound-cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("../oracle/outbound-requests.json")).unwrap();
    owner
        .batch_execute(corpus[0]["sql"].as_str().unwrap())
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker = OutboundWorker::new(
        WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap(),
        Arc::new(InlineOnly),
        Arc::new(Peer(listener.local_addr().unwrap())),
        "fixture.local".into(),
    );
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(worker.run_until(async {
        let _ = stopped.await;
    }));
    assert!(
        tokio::time::timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err(),
        "worker must wait for the first scheduled tick"
    );
    let (mut socket, _) = tokio::time::timeout(Duration::from_secs(12), listener.accept())
        .await
        .unwrap()
        .unwrap();
    socket.write_all(b"220 silent MX\r\n").await.unwrap();
    let mut socket = BufReader::new(socket);
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(2), socket.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(line, "EHLO fixture.local\r\n");
    let token: String = owner
        .query_one(
            "SELECT token::text FROM smtp_outbound_claims WHERE queue_id=9350011
          AND mailbox_id=9348021 AND attempt=0 AND in_flight IS NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!token.is_empty());
    owner
        .batch_execute(
            "UPDATE smtp_outbound_claims SET lease_until=clock_timestamp()+interval '30 seconds'
         WHERE queue_id=9350011",
        )
        .await
        .unwrap();
    // Advance just the runtime clock, keeping SQL time and the peer live.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if owner
                .query_one(
                    "SELECT token::text=$1 AND lease_until>clock_timestamp()+interval '4 minutes'
                   FROM smtp_outbound_claims WHERE queue_id=9350011",
                    &[&token],
                )
                .await
                .unwrap()
                .get::<_, bool>(0)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("silent MX must not outlive the lease heartbeat");
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("worker must drain on cancellation")
        .unwrap();
    line.clear();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), socket.read_line(&mut line))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(
        owner
            .query_one(
                "SELECT q.status='pending' AND q.attempt_count=0 AND q.next_attempt_at<=now()
            AND NOT EXISTS (SELECT FROM smtp_outbound_claims c WHERE c.queue_id=q.id)
         FROM outbound_queue q WHERE q.id=9350011 AND q.mailbox_id=9348021",
                &[],
            )
            .await
            .unwrap()
            .get::<_, bool>(0),
        "shutdown must release its recent, pre-transfer claim"
    );
    owner
        .batch_execute(include_str!("../oracle/outbound-cleanup.sql"))
        .await
        .unwrap();
}

/// The cases share one database and fixed fixtures: libtest's threads must take turns.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn an_invalid_queue_row_stops_the_batch_before_any_side_effects() {
    let _serial = SERIAL.lock().await;
    let db = setjoin_conformance::harness::Db::for_case("smtp-invalid-row").expect("test database");
    let owner = db.connect().await.unwrap();
    let cleanup = include_str!("../oracle/outbound-cleanup.sql");
    owner.batch_execute(cleanup).await.unwrap();
    owner.batch_execute(
        "INSERT INTO outbound_queue(id,message_id,from_addr,rcpt_addrs,raw_ref,queued_at) VALUES
          (9350011,'<first@smtp3.test>','sender@smtp3.test',ARRAY['invalid'],'inline\r\n',now()-interval '1 minute'),
          (9350012,'<last@smtp3.test>','sender@smtp3.test',ARRAY[NULL]::text[],'inline\r\n',now())",
    ).await.unwrap();
    let before = crate::smtp_receipts(&owner, "outbound").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker = OutboundWorker::new(
        WorkerPool::from_dsn(db.worker_dsn(), 2).unwrap(),
        Arc::new(InlineOnly),
        Arc::new(Peer(listener.local_addr().unwrap())),
        "fixture.local".into(),
    );
    let result = worker.tick().await;
    worker.close().await;
    let rows = owner
        .query(
            "SELECT status,attempt_count FROM outbound_queue WHERE id IN (9350011,9350012)",
            &[],
        )
        .await
        .unwrap();
    owner.batch_execute(cleanup).await.unwrap();
    assert!(
        result.is_err(),
        "the second recipient array cannot be decoded"
    );
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row.get::<_, String>(0), "pending");
        assert_eq!(row.get::<_, i32>(1), 0);
    }
    assert_eq!(crate::smtp_receipts(&owner, "outbound").await, before);
}

#[tokio::test]
async fn periodic_recovery_skips_locked_rows_then_finds_recent_and_legacy_claims() {
    let _serial = SERIAL.lock().await;
    let db =
        setjoin_conformance::harness::Db::for_case("smtp-live-recovery").expect("test database");
    let owner = db.connect().await.unwrap();
    let cleanup = include_str!("../oracle/outbound-cleanup.sql");
    owner.batch_execute(cleanup).await.unwrap();
    owner.batch_execute(
        "INSERT INTO outbound_queue(id,message_id,status,from_addr,rcpt_addrs,raw_ref,queued_at) VALUES
            (9350011,'<recent@smtp3.test>','pending','a@sender.test',ARRAY['invalid'],'raw\r\n',now()),
            (9350012,'<legacy@smtp3.test>','sending','a@sender.test',ARRAY['invalid'],'raw\r\n',now()),
            (9350013,'<live@smtp3.test>','pending','a@sender.test',ARRAY['invalid'],'raw\r\n',now()-interval '1 day');
         SELECT c.claim FROM outbound_queue q CROSS JOIN LATERAL
            smtp_outbound_claim(q.id,q.mailbox_id,q.attempt_count,q.xmin::text) c
            WHERE q.id IN (9350011,9350013);
         UPDATE smtp_outbound_claims SET claimed_at=now()-interval '6 minutes',
             lease_until=now()-interval '1 second' WHERE queue_id=9350011;",
    ).await.unwrap();
    owner
        .batch_execute("BEGIN; SELECT FROM outbound_queue WHERE id=9350011 FOR UPDATE")
        .await
        .unwrap();
    let worker = OutboundWorker::new(
        WorkerPool::from_dsn(db.worker_dsn(), 2).unwrap(),
        Arc::new(InlineOnly),
        Arc::new(Peer("127.0.0.1:1".parse().unwrap())),
        "fixture.local".into(),
    );
    tokio::time::timeout(Duration::from_secs(3), worker.tick())
        .await
        .expect("a locked claim must not stall the recovery sweep")
        .unwrap();
    let locked: String = owner
        .query_one("SELECT status FROM outbound_queue WHERE id=9350011", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(locked, "sending");
    owner.batch_execute("COMMIT").await.unwrap();
    worker.tick().await.unwrap();
    worker.close().await;
    let rows = owner
        .query(
            "SELECT q.status,q.attempt_count,c.queue_id IS NOT NULL
         FROM outbound_queue q LEFT JOIN smtp_outbound_claims c ON c.queue_id=q.id
         WHERE q.id BETWEEN 9350011 AND 9350013 ORDER BY q.id",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 3);
    for (row, (status, attempt, leased)) in rows.iter().zip([
        ("deferred", 1, false),
        ("uncertain", 0, false),
        ("sending", 0, true),
    ]) {
        assert_eq!(row.get::<_, String>(0), status);
        assert_eq!(row.get::<_, i32>(1), attempt);
        assert_eq!(row.get::<_, bool>(2), leased);
    }
    owner.batch_execute(cleanup).await.unwrap();
}

struct TwoMx {
    peer: std::net::SocketAddr,
    calls: std::sync::atomic::AtomicUsize,
}
impl Network for TwoMx {
    fn mx<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async { Ok(vec!["primary.test.".into(), "backup.test.".into()]) })
    }

    fn connect<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<TcpStream, String>> {
        Box::pin(async move {
            let prior = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if prior != 0 || host != "primary.test." {
                return Err("unexpected fallback connection".into());
            }
            TcpStream::connect(self.peer)
                .await
                .map_err(|e| e.to_string())
        })
    }
}

async fn command(io: &mut BufReader<TcpStream>, prefix: &str, reply: &[u8]) -> String {
    let mut line = String::new();
    assert!(io.read_line(&mut line).await.unwrap() > 0);
    assert!(line.starts_with(prefix), "expected {prefix}, got {line:?}");
    io.write_all(reply).await.unwrap();
    line
}

#[derive(Clone, Copy)]
enum Transfer {
    Data,
    MimeBinary,
    DeclaredBinary,
}

async fn interrupted_body(transfer: Transfer, cancel: bool) {
    let db = setjoin_conformance::harness::Db::for_case("smtp-uncertain").expect("test database");
    let owner = db.connect().await.unwrap();
    let cleanup = include_str!("../oracle/outbound-cleanup.sql");
    owner.batch_execute(cleanup).await.unwrap();
    let raw = match transfer {
        Transfer::Data => "Subject: test\r\n\r\nbody\r\n",
        Transfer::MimeBinary => "Content-Transfer-Encoding: binary\r\n\r\nbytes\r\n",
        Transfer::DeclaredBinary => "Content-Type: application/octet-stream\r\n\r\nleft\nright",
    };
    let binary = !matches!(transfer, Transfer::Data);
    let declared = matches!(transfer, Transfer::DeclaredBinary);
    owner
        .execute(
            "INSERT INTO outbound_queue(id,message_id,from_addr,rcpt_addrs,raw_ref,attempt_count,requires_binarymime)
         VALUES (9350011,'<unknown@smtp3.test>','sender@local.test',
            ARRAY['same@dest.test','same@dest.test','later@dest.test'],$1,19,$2)",
            &[&raw, &declared],
        )
        .await
        .unwrap();
    let before = crate::smtp_receipts(&owner, "outbound").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let net = Arc::new(TwoMx {
        peer: listener.local_addr().unwrap(),
        calls: Default::default(),
    });
    let make_worker = || {
        OutboundWorker::new(
            WorkerPool::from_dsn(db.worker_dsn(), 2).unwrap(),
            Arc::new(InlineOnly),
            net.clone(),
            "fixture.local".into(),
        )
    };
    let worker = make_worker();
    let (stop, stopped) = oneshot::channel();
    let task = if cancel {
        tokio::spawn(worker.run_until(async {
            let _ = stopped.await;
        }))
    } else {
        tokio::spawn(async move {
            worker.tick().await.unwrap();
            worker.close().await;
        })
    };
    let (socket, _) = listener.accept().await.unwrap();
    let mut io = BufReader::new(socket);
    io.write_all(b"220 ready\r\n").await.unwrap();
    command(
        &mut io,
        "EHLO ",
        b"250-mx\r\n250-CHUNKING\r\n250 BINARYMIME\r\n",
    )
    .await;
    for n in 1..=2 {
        if n == 2 {
            command(&mut io, "RSET\r\n", b"250 clean\r\n").await;
        }
        command(&mut io, "MAIL FROM:", b"250 ok\r\n").await;
        command(&mut io, "RCPT TO:<same@dest.test>\r\n", b"250 ok\r\n").await;
        if binary {
            let header = command(&mut io, "BDAT ", b"").await;
            assert_eq!(header, format!("BDAT {} LAST\r\n", raw.len()));
            let mut body = vec![0; raw.len()];
            io.read_exact(&mut body).await.unwrap();
            assert_eq!(body, raw.as_bytes());
        } else {
            command(&mut io, "DATA\r\n", b"354 go\r\n").await;
            let mut body = vec![0; raw.len() + 3];
            io.read_exact(&mut body).await.unwrap();
            assert_eq!(body, format!("{raw}.\r\n").as_bytes());
        }
        let checkpoint = owner
            .query_one(
                "SELECT in_flight,accepted FROM smtp_outbound_claims WHERE queue_id=9350011
             AND mailbox_id IS NULL AND attempt=19",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(checkpoint.get::<_, i32>(0), n);
        assert_eq!(checkpoint.get::<_, Vec<bool>>(1), [n == 2, false, false]);
        if n == 1 {
            io.write_all(b"250 queued\r\n").await.unwrap();
        }
    }
    // The first recipient is known accepted. Lose the final reply for the
    // second on the pooled connection, with a fresh connection and backup MX available.
    if cancel {
        stop.send(()).unwrap();
    } else {
        io.write_all(b"250-incomplete\r\n").await.unwrap();
        io.shutdown().await.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("the transfer must stop without waiting for another MX")
        .unwrap();
    let restarted = make_worker();
    restarted.tick().await.unwrap();
    restarted.close().await;
    assert_eq!(net.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let row = owner
        .query_one(
            "SELECT q.status,q.attempt_count,q.rcpt_addrs,q.last_error,
            NOT EXISTS(SELECT FROM smtp_outbound_claims c WHERE c.queue_id=q.id),q.requires_binarymime
         FROM outbound_queue q WHERE q.id=9350011",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "uncertain");
    assert_eq!(row.get::<_, i32>(1), 20);
    assert_eq!(
        row.get::<_, Vec<String>>(2),
        ["same@dest.test", "later@dest.test"]
    );
    assert_eq!(
        row.get::<_, String>(3),
        "SMTP delivery uncertain at remaining recipient 1. Manual reconciliation required."
    );
    assert!(row.get::<_, bool>(4));
    assert_eq!(row.get::<_, bool>(5), declared);
    let trace=owner.query_one(
        "SELECT event,rcpt_addr,details::text FROM message_trace WHERE message_id='<unknown@smtp3.test>'",&[],
    ).await.unwrap();
    assert_eq!(trace.get::<_, String>(0), "delivered");
    assert_eq!(trace.get::<_, String>(1), "same@dest.test");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&trace.get::<_, String>(2)).unwrap(),
        serde_json::json!({"delivered":1,"total":3})
    );
    assert_eq!(crate::smtp_receipts(&owner, "outbound").await, before + 1);
    owner.batch_execute(cleanup).await.unwrap();
}

#[tokio::test]
async fn lost_data_and_bdat_replies_block_pooled_and_alternate_mx_retries() {
    let _serial = SERIAL.lock().await;
    for transfer in [
        Transfer::Data,
        Transfer::MimeBinary,
        Transfer::DeclaredBinary,
    ] {
        tokio::time::timeout(Duration::from_secs(12), interrupted_body(transfer, false))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn cancellation_during_final_ack_preserves_the_accepted_subset() {
    let _serial = SERIAL.lock().await;
    tokio::time::timeout(
        Duration::from_secs(20),
        interrupted_body(Transfer::Data, true),
    )
    .await
    .unwrap();
}
