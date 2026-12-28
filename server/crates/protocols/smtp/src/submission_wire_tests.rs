//! Exercise the MSA on an in-memory stream with the normal mailbox and worker pools.
use super::*;
use futures_util::FutureExt;
use setjoin_conformance::harness::Db;
use tokio::io::{AsyncBufReadExt, DuplexStream};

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
        let value = message::Headers::parse(&raw).unwrap().message_id;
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
        "DELETE FROM public.admin_role_groups
           WHERE domain_scope=9501001 AND name='smtp5-message-id-sharing';\n",
        include_str!("../oracle/submission-cleanup.sql")
    );
    owner.batch_execute(CLEANUP).await.unwrap();
    let outcome = std::panic::AssertUnwindSafe(exercise_submission(&db, &owner))
        .catch_unwind()
        .await;
    owner.batch_execute(CLEANUP).await.unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

async fn exercise_submission(db: &Db, owner: &tokio_postgres::Client) {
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
