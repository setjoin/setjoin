//! Exercise the MSA on an in-memory stream with the normal mailbox and worker pools.
use super::*;
use crate::outbound::{Network, OutboundWorker, RawSource};
use futures_util::FutureExt;
use setjoin_conformance::harness::Db;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, DuplexStream};

mod auth_blobs {
    use crate as setjoin_smtp;
    include!("../tests/support/auth_blobs.rs");
}

const ALICE: &str = "alice@smtp5.test";
const BOB: &str = "bob@smtp5.test";
const DATE: &str = "Date: Mon, 02 Jan 2026 10:00:00 +0000\r\n";
const FOLDED: &str = "mEsSaGe-Id:\r\n\t<KeEp@original.test> \r\n";
const BODY: &[u8] = b"\xff\0\xfe\r\nMessage-ID: <body@outside.test>\r\nBcc: body\r\n";

#[test]
fn message_id_respects_folding_and_does_not_need_randomness_for_existing_ids() {
    let mut raw = format!("From: {ALICE}\r\n{FOLDED}Subject: hello\r\n\r\n").into_bytes();
    raw.extend_from_slice(BODY);
    let original = raw.clone();
    let value = message::Headers::parse(&raw).unwrap().message_id;
    let id = ensure_message_id(&mut raw, value, |_| panic!("unexpected entropy request")).unwrap();
    assert_eq!(id, "<KeEp@original.test>");
    assert_eq!(raw, original);

    for fields in ["Message-ID:\r\n\t \r\n", "Message-Id:   \r\n", ""] {
        let mut raw = format!("From: {ALICE}\r\n{fields}Subject: hello\r\n\r\n").into_bytes();
        raw.extend_from_slice(BODY);
        let value = message::Headers::parse(&raw).unwrap().message_id;
        let original = raw.clone();
        assert_eq!(
            ensure_message_id(&mut raw, value.clone(), |_| Err(ring::error::Unspecified)),
            Err(reducer_reply::TEMPORARY)
        );
        assert_eq!(raw, original);
        let id = ensure_message_id(&mut raw, value, |dst| {
            dst.fill(0x5a);
            Ok(())
        })
        .unwrap();
        assert!(id.starts_with("<5a5a5a5a5a5a5a5a@") && id.ends_with('>'));
        let expected = if fields.is_empty() {
            format!("Message-ID: {id}\r\nFrom: {ALICE}\r\nSubject: hello\r\n\r\n")
        } else {
            format!("From: {ALICE}\r\nMessage-ID: {id}\r\nSubject: hello\r\n\r\n")
        };
        assert_eq!(raw, [expected.as_bytes(), BODY].concat());
    }
}

#[test]
fn duplicate_message_ids_and_orphan_folds_are_not_repaired() {
    for fields in [
        "Message-ID:\r\nMessage-Id: <second@example.test>\r\n",
        "Message-ID: <first@example.test>\r\nMESSAGE-ID: \r\n",
        "Message-ID: <one@example.test>\r\nMessage-ID: <one@example.test>\r\n",
        " orphan\r\n",
    ] {
        let mut raw = format!("{fields}From: {ALICE}\r\n\r\n").into_bytes();
        let value = match message::Headers::parse(&raw) {
            Some(headers) => headers.message_id,
            None => {
                assert!(fields.starts_with(' '));
                String::new()
            }
        };
        let original = raw.clone();
        assert_eq!(
            ensure_message_id(&mut raw, value, |_| panic!("unexpected entropy request")),
            Err("554 5.6.0 Invalid message headers\r\n")
        );
        assert_eq!(raw, original);
    }
}

async fn reply(peer: &mut BufReader<DuplexStream>, expected: &str) {
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(2), peer.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(line, expected);
}

#[tokio::test]
async fn submission_message_id_binds_wire_blob_queue_and_all_mailbox_copies() {
    let Some(db) = Db::for_case("smtp5-message-id") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    const CLEANUP: &str = concat!(
        "DELETE FROM public.message_trace WHERE message_id='<printable-bdat@smtp5.test>';\n",
        "DELETE FROM public.admin_role_groups
           WHERE domain_scope=9501001 AND name='smtp5-message-id-sharing';\n",
        include_str!("../oracle/submission-cleanup.sql")
    );
    owner.batch_execute(CLEANUP).await.unwrap();
    let outcome = std::panic::AssertUnwindSafe(async {
        let (sent, expected) = printable_binary_handoff(&db, &owner).await;
        owner.batch_execute(CLEANUP).await.unwrap();
        exercise_submission(&db, &owner).await;
        assert_eq!(sent, expected, "accepted BINARYMIME changed during relay");
    })
    .catch_unwind()
    .await;
    owner.batch_execute(CLEANUP).await.unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

async fn submission_fixture(
    db: &Db,
    owner: &tokio_postgres::Client,
) -> (
    Submission,
    State,
    BufReader<DuplexStream>,
    Arc<auth_blobs::Blobs>,
) {
    let blobs = Arc::new(auth_blobs::Blobs::default());
    // One worker connection also checks that vacation suppression does not
    // leak into the following ordinary submission.
    let server = Submission::new(WorkerPool::from_dsn(db.worker_dsn(), 1).unwrap())
        .with_tx_factory(TxFactory::new(
            setjoin_pg::AppPool::from_dsn(db.app_dsn(), 3).unwrap(),
        ))
        .with_blob_store(blobs.clone());
    let (client, stream) = tokio::io::duplex(4096);
    let mut peer = BufReader::new(client);
    let mut state = State::new(
        "127.0.0.1".to_owned(),
        Box::new(stream),
        Arc::new(watch::channel(false).0),
    );
    owner
        .batch_execute(include_str!("../oracle/submission-seed.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(
            "INSERT INTO mailbox_delegates(mailbox_id,user_id,permission,granted_by)
               VALUES (9501022,9501011,'send_as',9501012),
                      (9501022,9501011,'send_on_behalf',9501012);
             INSERT INTO vacation_settings(mailbox_id,enabled,subject,body_text)
               VALUES (9501022,true,'vacation','automatic');
             WITH g AS (INSERT INTO admin_role_groups(name,permissions,domain_scope)
               VALUES ('smtp5-message-id-sharing',ARRAY['sharing.manage'],9501001) RETURNING id)
             INSERT INTO admin_role_assignments(user_id,role_group_id) SELECT 9501012,id FROM g;",
        )
        .await
        .unwrap();
    // V035 disables shared Sent copies by default. Exercise both destinations
    // for each delegation mode through the same worker policy as production.
    let policy = serde_json::json!({
        "policy": "both",
        "messageCopyForSentAsEnabled": true,
        "messageCopyForSendOnBehalfEnabled": true
    })
    .to_string();
    let mut tx = server
        .db
        .begin_read_committed_write_bounded(Duration::from_secs(10))
        .await
        .unwrap();
    tx.query(
        "SELECT public.mail_delegation_policy_set(9501012,9501022,$1,'SMTP Message-ID copies')",
        &[(&policy, Type::TEXT)],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    server
        .admit(
            &mut state,
            9501011,
            ALICE,
            std::time::SystemTime::now(),
            None,
        )
        .await
        .unwrap();
    reply(&mut peer, "235 Authentication successful\r\n").await;

    (server, state, peer, blobs)
}

async fn exercise_submission(db: &Db, owner: &tokio_postgres::Client) {
    let (server, mut state, mut peer, blobs) = submission_fixture(db, owner).await;
    let mut generated = std::collections::BTreeSet::new();
    let mut accepted = 0;
    for (name, from, id_field, extra) in [
        ("entropy", ALICE, "", ""),
        (
            "duplicate",
            ALICE,
            "Message-ID:\r\nmEsSaGe-ID: <two@example.org>\r\n",
            "",
        ),
        (
            "missing",
            ALICE,
            "",
            "Auto-Submitted:\r\n auto-generated\r\n",
        ),
        ("folded", ALICE, FOLDED, ""),
        ("blank", ALICE, "Message-ID:\t \r\n \t\r\n", ""),
        ("send_as", BOB, "", ""),
        ("send_on_behalf", BOB, "", ""),
    ] {
        let delegated = from == BOB;
        let to = if delegated { "guest@smtp5.test" } else { BOB };
        let envelope = if name == "send_on_behalf" {
            ALICE
        } else {
            from
        };
        let via_data = name == "missing";
        let options = if via_data { "" } else { " BODY=BINARYMIME" };
        let body = if via_data {
            b"Message-ID: body only\r\n".as_slice()
        } else {
            BODY
        };
        server
            .mail(&mut state, &format!("FROM:<{envelope}>{options}"))
            .await
            .unwrap();
        reply(&mut peer, "250 OK\r\n").await;
        for recipient in [to, "external@example.org"] {
            server
                .rcpt(&mut state, &format!("TO:<{recipient}>"))
                .await
                .unwrap();
            reply(&mut peer, "250 OK\r\n").await;
        }
        let originator = format!("From: Name <{from}>\r\n");
        let visible = format!(
            "To: <{to}>\r\n{DATE}Subject: {name}\r\n{extra}\
             Content-Type: application/octet-stream\r\n\r\n"
        );
        let blind =
            "Bcc: hidden@example.org,\r\n second@example.org\r\nResent-Bcc: secret@example.org\r\n";
        let mut input = format!("{id_field}{originator}{blind}{visible}").into_bytes();
        input.extend_from_slice(body);
        if name == "entropy" {
            assert!(!server
                .submit(&mut state, input, |_| Err(ring::error::Unspecified))
                .await
                .unwrap());
            reply(&mut peer, reducer_reply::TEMPORARY).await;
        } else {
            peer.get_mut().write_all(&input).await.unwrap();
            if via_data {
                peer.get_mut().write_all(b".\r\n").await.unwrap();
                assert!(server.data(&mut state, "DATA", "").await.unwrap());
                reply(
                    &mut peer,
                    "354 Start mail input; end with <CRLF>.<CRLF>\r\n",
                )
                .await;
            } else {
                assert!(server
                    .data(&mut state, "BDAT", &format!("{} LAST", input.len()))
                    .await
                    .unwrap());
            }
            if name == "duplicate" {
                reply(&mut peer, "554 5.6.0 Invalid message headers\r\n").await;
            } else {
                reply(&mut peer, "250 OK\r\n").await;
                accepted += 1;
            }
        }
        let rows = owner
            .query(
                "SELECT mailbox_id,message_id,raw_ref,size_bytes FROM messages
                 WHERE mailbox_id BETWEEN 9501021 AND 9501023 AND subject=$1 ORDER BY mailbox_id",
                &[&name],
            )
            .await
            .unwrap();
        let queue = owner
            .query(
                "SELECT message_id,raw_ref,rcpt_addrs FROM outbound_queue_hot
                 WHERE mailbox_id IN (9501021,9501022) ORDER BY id",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(queue.len(), accepted);
        assert_eq!(blobs.0.lock().unwrap().len(), accepted);
        if matches!(name, "entropy" | "duplicate") {
            assert!(rows.is_empty());
            continue;
        }
        let mut mailboxes = vec![9501021_i64, 9501022];
        if delegated {
            mailboxes.push(9501023);
        }
        assert_eq!(rows.len(), mailboxes.len(), "{name}");
        let id: &str = rows[0].get("message_id");
        let field = if id_field == FOLDED {
            assert_eq!(id, "<KeEp@original.test>");
            FOLDED.to_owned()
        } else {
            let (token, host) = id
                .strip_prefix('<')
                .unwrap()
                .strip_suffix('>')
                .unwrap()
                .split_once('@')
                .unwrap();
            assert_eq!(token.len(), 16);
            assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(!host.is_empty());
            assert!(generated.insert(id.to_owned()));
            format!("Message-ID: {id}\r\n")
        };
        let headers = match name {
            "send_on_behalf" => format!("From: <{from}>\r\nSender: <{ALICE}>\r\n{field}{visible}"),
            "send_as" => format!("From: <{from}>\r\n{field}{visible}"),
            _ => format!("{field}{originator}{visible}"),
        };
        let expected = [headers.as_bytes(), body].concat();
        let key = format!("blobs/{:x}", Sha256::digest(&expected));
        assert_eq!(
            STANDARD.decode(&blobs.0.lock().unwrap()[&key]).unwrap(),
            expected
        );
        for (row, mailbox) in rows.iter().zip(mailboxes) {
            assert_eq!(row.get::<_, i64>("mailbox_id"), mailbox);
            assert_eq!(row.get::<_, &str>("message_id"), id);
            assert_eq!(row.get::<_, &str>("raw_ref"), key);
            assert_eq!(row.get::<_, i64>("size_bytes"), expected.len() as i64);
        }
        let queued = queue.last().unwrap();
        assert_eq!(queued.get::<_, &str>("message_id"), id);
        assert_eq!(queued.get::<_, &str>("raw_ref"), key);
        assert_eq!(
            queued.get::<_, Vec<String>>("rcpt_addrs"),
            ["external@example.org"]
        );
        let replies = owner
            .query(
                "SELECT 1 FROM vacation_replies WHERE mailbox_id=9501022 AND sender_email=$1",
                &[&ALICE],
            )
            .await
            .unwrap();
        assert_eq!(replies.len(), usize::from(name != "missing"), "{name}");
    }
}

// RFC 3030 section 3 (docs/ref/rfcs/rfc3030-bdat-chunking.txt) and
// src/outbound/DOX.md require byte-preserving relay after accepting BINARYMIME.
// The only declaration here is on MAIL. Neither the printable body nor its
// MIME headers tell the queue reader to preserve LF and the missing final CRLF.
async fn printable_binary_handoff(db: &Db, owner: &tokio_postgres::Client) -> (String, String) {
    let (server, mut state, mut peer, blobs) = submission_fixture(db, owner).await;
    let raw = format!(
        "From: {ALICE}\r\nTo: receiver@dest.test\r\n{DATE}\
         Message-ID: <printable-bdat@smtp5.test>\r\nSubject: printable binary\r\n\
         MIME-Version: 1.0\r\nContent-Type: application/octet-stream\r\n\r\nleft\nright"
    );
    server
        .mail(&mut state, &format!("FROM:<{ALICE}> BODY=BINARYMIME"))
        .await
        .unwrap();
    reply(&mut peer, "250 OK\r\n").await;
    server
        .rcpt(&mut state, "TO:<receiver@dest.test>")
        .await
        .unwrap();
    reply(&mut peer, "250 OK\r\n").await;
    peer.get_mut().write_all(raw.as_bytes()).await.unwrap();
    assert!(server
        .data(&mut state, "BDAT", &format!("{} LAST", raw.len()))
        .await
        .unwrap());
    reply(&mut peer, "250 OK\r\n").await;

    let queued = owner
        .query_one(
            "SELECT q.id,q.raw_ref,q.from_addr='alice@smtp5.test'
                AND q.rcpt_addrs=ARRAY['receiver@dest.test'] AND q.status='pending'
                AND q.attempt_count=0 AND q.requires_binarymime
                AND m.raw_ref=q.raw_ref AND m.message_id=q.message_id
                AND (SELECT count(*) FROM rust_operation_receipts r
                     WHERE r.family='smtp' AND r.command='submission' AND r.xmin=q.xmin)=1,
                (SELECT count(*) FROM messages s
                 WHERE s.mailbox_id=q.mailbox_id AND s.message_id=q.message_id) AS sender_copies,
                EXISTS (SELECT FROM message_tags mt
                        JOIN tags t ON t.id=mt.tag_id AND t.mailbox_id=m.mailbox_id
                        WHERE mt.message_id=m.id AND mt.received_at=m.received_at
                          AND t.name='Sent' AND t.exclusive_group='location') AS in_sent
             FROM outbound_queue_hot q JOIN messages m
               ON m.id=q.message_pk AND m.mailbox_id=q.mailbox_id
             WHERE q.mailbox_id=9501021 AND q.message_id='<printable-bdat@smtp5.test>'",
            &[],
        )
        .await
        .unwrap();
    let id: i64 = queued.get(0);
    let key: &str = queued.get(1);
    assert!(queued.get::<_, bool>(2));
    assert_eq!(queued.get::<_, i64>("sender_copies"), 1);
    assert!(queued.get::<_, bool>("in_sent"));
    assert_eq!(blobs.get(key).await.unwrap(), raw.as_bytes());
    owner
        .batch_execute("SELECT drain_outbound_hot()")
        .await
        .unwrap();

    const RECEIPTS: &str = "SELECT count(*) FROM rust_operation_receipts
                            WHERE family='smtp' AND command='outbound'";
    let before: i64 = owner.query_one(RECEIPTS, &[]).await.unwrap().get(0);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker = OutboundWorker::new(
        server.db.clone(),
        blobs,
        Arc::new(Loopback(listener.local_addr().unwrap())),
        "fixture.local".into(),
    );
    let sent = tokio::time::timeout(Duration::from_secs(10), async {
        let (result, sent) = tokio::join!(worker.tick(), capture_relay(listener));
        result.unwrap();
        worker.tick().await.unwrap();
        worker.close().await;
        sent
    })
    .await
    .expect("bounded loopback delivery");
    let after: i64 = owner.query_one(RECEIPTS, &[]).await.unwrap().get(0);
    assert_eq!(after, before + 1);
    let row = owner
        .query_one(
            "SELECT q.status='delivered' AND q.attempt_count=1 AND q.requires_binarymime
                AND NOT EXISTS (SELECT FROM smtp_outbound_claims c WHERE c.queue_id=q.id)
                AND (SELECT count(*) FROM rust_operation_receipts r
                     WHERE r.family='smtp' AND r.command='outbound' AND r.xmin=q.xmin)=1
                AND (SELECT count(*) FROM delivery_attempts a
                     WHERE a.mailbox_id=q.mailbox_id AND a.message_pk=q.message_pk
                       AND a.recipient_email='receiver@dest.test' AND a.outcome='accepted')=1
             FROM outbound_queue q WHERE q.id=$1 AND q.mailbox_id=9501021 AND q.raw_ref=$2",
            &[&id, &key],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0));
    simultaneous_modes(db, owner, key).await;
    let expected = format!(
        "EHLO fixture.local\r\nMAIL FROM:<{ALICE}> BODY=BINARYMIME\r\n\
         RCPT TO:<receiver@dest.test>\r\nBDAT {} LAST\r\n{raw}",
        raw.len()
    );
    (sent, expected)
}

// Hold two independent backend leases before either reservation starts.
// Neither the shared blob key nor the repeated Message-ID determines BODY.
async fn simultaneous_modes(db: &Db, owner: &tokio_postgres::Client, raw_ref: &str) {
    let pool = WorkerPool::from_dsn(db.worker_dsn(), 2).unwrap();
    let begin = || pool.begin_read_committed_write_bounded(Duration::from_secs(10));
    let (a, b) = tokio::try_join!(begin(), begin()).unwrap();
    let submit = async |mut tx: setjoin_pg::WorkerTx, binary: bool| {
        let id = "<printable-bdat@smtp5.test>";
        let rows = tx
            .query(
                "SELECT pg_backend_pid(),public.smtp_submission_reserve(
                   9501011,9501021,'alice@smtp5.test','owner','[\"receiver@dest.test\"]',$1)::text",
                &[(&raw_ref, Type::TEXT)],
            )
            .await
            .unwrap();
        let pid: i32 = rows[0].get(0);
        tx.set_smtp_submission_transfer(raw_ref, id, binary)
            .await
            .unwrap();
        let rows = tx
            .query(
                "SELECT message_id FROM public.smtp_submission_send(
                   9501011,9501021,$1,$2,'alice@smtp5.test','[]','[]','[]',
                   'paired submission',NULL,NULL,'body',NULL,4,false,NULL,'[\"receiver@dest.test\"]')",
                &[(&raw_ref, Type::TEXT), (&id, Type::TEXT)],
            )
            .await
            .unwrap();
        let message: i64 = rows[0].get(0);
        tx.commit().await.unwrap();
        (pid, message)
    };
    let ((left, marked), (right, ordinary)) = tokio::join!(submit(a, true), submit(b, false));
    assert_ne!(left, right);
    assert_ne!(marked, ordinary);
    for (message, binary) in [(marked, true), (ordinary, false)] {
        let row = owner
            .query_one(
                "SELECT requires_binarymime FROM outbound_queue_hot WHERE mailbox_id=9501021
                 AND message_pk=$1 AND raw_ref=$2 AND message_id='<printable-bdat@smtp5.test>'",
                &[&message, &raw_ref],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, bool>(0), binary);
    }
}

impl RawSource for auth_blobs::Blobs {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let data = self.0.lock().unwrap();
            let encoded = data.get(key).ok_or("missing submission blob")?;
            STANDARD.decode(encoded).map_err(|e| e.to_string())
        })
    }
}

struct Loopback(std::net::SocketAddr);

impl Network for Loopback {
    fn mx<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
        assert_eq!(domain, "dest.test");
        Box::pin(async { Ok(vec!["mx.dest.test.".into()]) })
    }

    fn connect<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<TcpStream, String>> {
        Box::pin(async move { TcpStream::connect(self.0).await.map_err(|e| e.to_string()) })
    }
}

// Accept both wire formats through their final reply. Checking the transcript
// after settlement keeps a DATA regression from stranding a live queue claim.
async fn capture_relay(listener: TcpListener) -> String {
    let (stream, _) = listener.accept().await.unwrap();
    let mut io = BufReader::new(stream);
    io.write_all(b"220 loopback ready\r\n").await.unwrap();
    let mut wire = String::new();
    for reply in [
        "250-mx\r\n250-CHUNKING\r\n250 BINARYMIME\r\n",
        "250 sender\r\n",
        "250 recipient\r\n",
    ] {
        io.read_line(&mut wire).await.unwrap();
        io.write_all(reply.as_bytes()).await.unwrap();
    }
    let start = wire.len();
    io.read_line(&mut wire).await.unwrap();
    let transfer = &wire[start..];
    if transfer == "DATA\r\n" {
        io.write_all(b"354 continue\r\n").await.unwrap();
        while !wire.ends_with("\r\n.\r\n") {
            let n = io.read_line(&mut wire).await.unwrap();
            assert!(n > 0 && wire.len() <= 4096, "invalid fixture DATA");
        }
    } else {
        let count: usize = transfer
            .strip_prefix("BDAT ")
            .and_then(|s| s.strip_suffix(" LAST\r\n"))
            .and_then(|s| s.parse().ok())
            .filter(|&size| size <= 4096)
            .expect("bounded fixture BDAT");
        let mut body = vec![0; count];
        io.read_exact(&mut body).await.unwrap();
        wire.push_str(std::str::from_utf8(&body).unwrap());
    }
    io.write_all(b"250 accepted\r\n").await.unwrap();
    wire
}
