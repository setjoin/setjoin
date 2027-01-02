//! Two real inbound transactions, hot-queue drain and a loopback receiving MTA.
use crate::{auth_blobs::Blobs, session, smtp_peer::Peer, support};
use futures_util::{future::BoxFuture, FutureExt};
use mailparse::MailHeaderMap;
use setjoin_conformance::harness::Db;
use setjoin_pg::WorkerPool;
use setjoin_smtp::{
    outbound::{Network, OutboundWorker, RawSource},
    DeliveryFeatures, Server,
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};
use tokio_postgres::Client;

const PATH: &str = "Reply+OOF@dest.test";
const CLEAN_RESPONSES: &str = "
    DELETE FROM delivery_attempts WHERE mailbox_id=9348021;
    DELETE FROM message_trace WHERE details->>'mailbox_id'='9348021'
       OR message_id IN (SELECT message_id FROM messages WHERE mailbox_id=9348021);
    DELETE FROM outbound_queue WHERE mailbox_id=9348021;
    DELETE FROM outbound_queue_hot WHERE mailbox_id=9348021;
    DELETE FROM vacation_replies WHERE mailbox_id=9348021;
    DELETE FROM vacation_settings WHERE mailbox_id=9348021;";

struct Loopback(SocketAddr);
impl Network for Loopback {
    fn mx<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
        assert_eq!(domain, "dest.test");
        Box::pin(async { Ok(vec!["mx.dest.test.".into()]) })
    }
    fn connect<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<TcpStream, String>> {
        Box::pin(async move { TcpStream::connect(self.0).await.map_err(|e| e.to_string()) })
    }
}

struct InlineOnly;
impl RawSource for InlineOnly {
    fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        panic!("vacation response unexpectedly requested object storage")
    }
}

async fn inbound(addr: SocketAddr) -> Peer {
    let mut peer = Peer::connect(addr).await;
    peer.reply(220, "mailserver ESMTP").await;
    peer.send(b"EHLO incoming.test\r\n").await;
    peer.ehlo(None).await;
    peer
}

async fn receive(peer: &mut Peer, reverse_path: &str, extra: &str) {
    peer.send(
        format!("MAIL FROM:<{reverse_path}>\r\nRCPT TO:<alias@smtp1.test>\r\nDATA\r\n").as_bytes(),
    )
    .await;
    peer.reply(250, "OK").await;
    peer.reply(250, "OK").await;
    peer.reply(354, "Start mail input; end with <CRLF>.<CRLF>")
        .await;
    peer.send(
        format!(
            "From: Bob <bob@smtp1-other.test>\r\nSender: sender@author.test\r\n\
         Return-Path: <forged@author.test>\r\nReply-To: unrelated@author.test\r\n\
         To: alias@smtp1.test\r\nMessage-ID: <same@incoming.test>\r\nSubject: Hello\r\n\
         {extra}\r\nAuto-Submitted: auto-replied\r\n.\r\n"
        )
        .as_bytes(),
    )
    .await;
    peer.reply(250, "OK").await;
}

// Hold the target row until two independent worker sessions are waiting on
// the reservation and mailbox locks. Both submissions must still commit.
async fn race(owner: &Client, a: &mut Peer, b: &mut Peer) {
    owner
        .batch_execute("BEGIN; SELECT FROM mailboxes WHERE id=9348021 FOR UPDATE")
        .await
        .unwrap();
    let release =
        async {
            let blocked =
                timeout(Duration::from_secs(2), async {
                    loop {
                        let waiting:i64=owner.query_one(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()
                      AND usename='setjoin_worker' AND wait_event_type='Lock'",&[]
                ).await.unwrap().get(0);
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
                .await;
            owner.batch_execute("ROLLBACK").await.unwrap();
            blocked.expect("two concurrent vacation transactions");
        };
    tokio::join!(
        receive(a, PATH, "Auto-Submitted:\r\n NO; x=1\r\n"),
        receive(b, PATH, ""),
        release
    );
}

async fn remote(listener: TcpListener) -> Vec<u8> {
    let (stream, _) = listener.accept().await.unwrap();
    let mut io = BufReader::new(stream);
    io.write_all(b"220 loopback ready\r\n").await.unwrap();
    for (expected, reply) in [
        ("EHLO fixture.local\r\n", "250 loopback\r\n"),
        ("MAIL FROM:<>\r\n", "250 OK\r\n"),
        ("RCPT TO:<Reply+OOF@dest.test>\r\n", "250 OK\r\n"),
        ("DATA\r\n", "354 continue\r\n"),
    ] {
        let mut line = String::new();
        io.read_line(&mut line).await.unwrap();
        assert_eq!(line, expected);
        io.write_all(reply.as_bytes()).await.unwrap();
    }
    let mut body = Vec::new();
    loop {
        let start = body.len();
        let len = io.read_until(b'\n', &mut body).await.unwrap();
        assert!((2..=1000).contains(&len));
        assert!(body.ends_with(b"\r\n"));
        if &body[start..] == b".\r\n" {
            body.truncate(start);
            break;
        }
    }
    io.write_all(b"250 accepted\r\n").await.unwrap();
    body
}

async fn verify_transport(pool: WorkerPool, owner: &Client) {
    let row = owner.query_one(
        "SELECT q.raw_ref, q.message_id, q.from_addr='' AND q.rcpt_addrs=ARRAY['Reply+OOF@dest.test']
          AND m.raw_ref=q.raw_ref AND m.size_bytes=octet_length(q.raw_ref)
          AND m.from_addr='alice@smtp1.test' AND m.body_text='Outside — back Monday'
          AND m.to_addrs='[{\"email\":\"Reply+OOF@dest.test\"}]'
          AND m.message_id=q.message_id AND m.in_reply_to='<same@incoming.test>'
         FROM outbound_queue_hot q JOIN messages m ON m.mailbox_id=q.mailbox_id AND m.id=q.message_pk
         WHERE q.mailbox_id=9348021",&[]
    ).await.unwrap();
    let raw: &str = row.get(0);
    let message_id: &str = row.get(1);
    assert!(row.get::<_, bool>(2));
    owner
        .batch_execute("SELECT drain_outbound_hot(); SELECT drain_outbound_hot();")
        .await
        .unwrap();
    let before = crate::smtp_receipts(owner, "outbound").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker = OutboundWorker::new(
        pool,
        Arc::new(InlineOnly),
        Arc::new(Loopback(listener.local_addr().unwrap())),
        "fixture.local".into(),
    );
    let (result, wire) = timeout(Duration::from_secs(10), async {
        tokio::join!(worker.tick(), remote(listener))
    })
    .await
    .expect("loopback SMTP response delivery");
    result.unwrap();
    worker.tick().await.unwrap();
    worker.close().await;
    assert_eq!(raw.as_bytes(), wire);
    let parsed = mailparse::parse_mail(&wire).unwrap();
    for (name, value) in [
        ("From", "alice@smtp1.test"),
        ("To", PATH),
        ("Auto-Submitted", "auto-replied"),
        ("X-Auto-Response-Suppress", "All"),
        ("Message-ID", message_id),
        ("In-Reply-To", "<same@incoming.test>"),
        ("Subject", "Away — Monday Bcc: trap@outside.test"),
    ] {
        assert_eq!(parsed.headers.get_all_values(name), [value], "{name}");
    }
    assert!(parsed.headers.get_first_value("Date").is_some());
    assert!(parsed.headers.get_first_value("Bcc").is_none());
    assert_eq!(parsed.ctype.mimetype, "multipart/alternative");
    assert_eq!(parsed.subparts.len(), 2);
    assert_eq!(
        parsed.subparts[0].get_body().unwrap(),
        "Outside — back Monday"
    );
    assert_eq!(parsed.subparts[1].get_body().unwrap(), "<p>Outside</p>");
    assert_eq!(crate::smtp_receipts(owner, "outbound").await, before + 1);
    assert!(owner
        .query_one(
            "SELECT q.status='delivered' AND q.attempt_count=1 AND
           (SELECT count(*) FROM delivery_attempts a WHERE a.mailbox_id=q.mailbox_id
              AND a.message_pk=q.message_pk AND a.outcome='accepted')=1
         FROM outbound_queue q WHERE q.mailbox_id=9348021",
            &[]
        )
        .await
        .unwrap()
        .get::<_, bool>(0));
}

#[tokio::test]
async fn concurrent_vacation_commits_once_and_reaches_peer_with_null_sender() {
    let _inbound = session::SERIAL.lock().await;
    let _outbound = support::SERIAL.lock().await;
    let db = Db::for_case("smtp-vacation-peer").expect("test database");
    let owner = db.connect().await.unwrap();
    owner.batch_execute(CLEAN_RESPONSES).await.unwrap();
    owner.batch_execute(session::CLEANUP).await.unwrap();
    owner.batch_execute(session::SEED).await.unwrap();
    let pool = WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap();
    let server = Server::new()
        .with_database(pool.clone())
        .with_blob_store(Arc::new(Blobs::default()))
        .with_delivery_features(DeliveryFeatures {
            vacation: true,
            audit: true,
            ..Default::default()
        });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    let outcome =
        std::panic::AssertUnwindSafe(async {
            owner
                .batch_execute(
                    "SELECT set_vacation(9348021,true,E'Away — Monday\\r\\nBcc: trap@outside.test',
             'Private',NULL,'Outside — back Monday','<p>Outside</p>');",
                )
                .await
                .unwrap();
            let before = crate::smtp_receipts(&owner, "inbound").await;
            let mut a = inbound(addr).await;
            let mut b = inbound(addr).await;
            receive(&mut a, "", "").await;
            receive(
                &mut a,
                "auto@dest.test",
                "Auto-Submitted: no\r\nAUTO-SUBMITTED:\r\n auto-generated\r\n",
            )
            .await;
            receive(&mut a, "list@dest.test", "List-Id: <group@dest.test>\r\n").await;
            race(&owner, &mut a, &mut b).await;
            for mut peer in [a, b] {
                peer.send(b"QUIT\r\n").await;
                peer.reply(221, "Bye").await;
                peer.closed().await;
            }
            assert_eq!(crate::smtp_receipts(&owner, "inbound").await, before + 5);
            assert!(owner.query_one(
            "SELECT (SELECT count(*) FROM messages WHERE mailbox_id=9348021 AND subject='Hello'
                 AND from_addr='bob@smtp1-other.test')=5
              AND (SELECT count(*) FROM webhook_publications WHERE subject_mailbox_id=9348021
                 AND event_type='mail.received')=5
              AND (SELECT array_agg(sender_email) FROM vacation_replies WHERE mailbox_id=9348021)
                 =ARRAY['reply+oof@dest.test']
              AND (SELECT sending_sent_today FROM mailboxes WHERE id=9348021)=1
              AND (SELECT count(*) FROM outbound_queue_hot WHERE mailbox_id=9348021)=1",&[]
        ).await.unwrap().get::<_,bool>(0));
            verify_transport(pool, &owner).await;
        })
        .catch_unwind()
        .await;
    if outcome.is_err() {
        owner.batch_execute("ROLLBACK").await.unwrap();
    }
    let _ = stop.send(true);
    let stopped = task.await;
    owner.batch_execute(CLEAN_RESPONSES).await.unwrap();
    owner.batch_execute(session::CLEANUP).await.unwrap();
    stopped.unwrap().unwrap();
    if let Err(error) = outcome {
        std::panic::resume_unwind(error);
    }
}
