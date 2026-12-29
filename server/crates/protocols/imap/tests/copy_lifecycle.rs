//! Exercise COPY through the app listener and verify the committed identities as owner.
use crate::common::{self, peer, peer::Peer};
use futures_util::FutureExt;
use setjoin_conformance::harness::Db;
use setjoin_imap::Server;
use sha2::{Digest as _, Sha256};
use std::{net::Ipv4Addr, panic::AssertUnwindSafe, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};
use tokio_postgres::Client;

async fn run_case(name: &str, exercise: impl AsyncFnOnce(&Client, &mut Peer, &Db)) {
    run_with_server(name, std::convert::identity, exercise).await;
}

async fn run_with_server(
    name: &str,
    configure: impl FnOnce(Server) -> Server,
    exercise: impl AsyncFnOnce(&Client, &mut Peer, &Db),
) {
    const CLEANUP: &str = include_str!("../oracle/session-cleanup.sql");
    common::serial().await;
    let db = Db::for_case(name).expect("disposable PostgreSQL");
    let owner = db.connect().await.unwrap();
    owner.batch_execute(CLEANUP).await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/session-seed.sql"))
        .await
        .unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(configure(common::server(&db, "plain"))).serve(listener, rx));
    let outcome = AssertUnwindSafe(async {
        let mut client = Peer::connect(addr, "plain").await;
        client
            .send("l LOGIN alice@imap3.test imap3-app-token-alice\r\n")
            .await;
        client.expect("login", &peer::login("l")).await;
        exercise(&owner, &mut client, &db).await;
        client.quiet(name).await;
    })
    .catch_unwind()
    .await;
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    owner.batch_execute(CLEANUP).await.unwrap();
    if let Err(err) = outcome {
        std::panic::resume_unwind(err);
    }
}

async fn inbox(client: &mut Peer) {
    client.send("s SELECT INBOX\r\n").await;
    client
        .expect_all("Inbox", peer::selected("s", false, 6, 1111, 21))
        .await;
}

async fn copy(client: &mut Peer, command: &str, mapping: &str) {
    client.send(format!("c {command}\r\n")).await;
    client
        .expect(command, &format!("* OK [COPYUID {mapping}] COPY completed"))
        .await;
    client.expect(command, "c OK COPY completed").await;
}

#[tokio::test]
async fn repeated_location_copies_survive_independent_store_and_purge() {
    run_case("imap-copy-lifecycle", async |owner, client, _| {
        inbox(client).await;
        copy(client, "COPY 2:1,2 Sent", "1000 3,5 1,2").await;
        copy(client, "UID COPY 3 Sent", "1000 3 3").await;

        // Each create points to a new Sent row with the original content and INTERNALDATE.
        let rows = owner
            .query(
                "SELECT j.op, j.entity_id, src.id, mt.imap_uid \
                 FROM jmap_changes_journal j \
                 JOIN messages m ON m.mailbox_id = j.mailbox_id AND m.id = j.entity_id \
                 JOIN tags t ON t.mailbox_id = m.mailbox_id AND t.id = m.folder_id \
                 JOIN message_tags mt ON mt.tag_id = t.id AND mt.message_id = m.id \
                   AND mt.received_at = m.received_at AND mt.is_primary \
                 JOIN messages src ON src.mailbox_id = m.mailbox_id AND src.id IN (9345101,9345102) \
                   AND src.received_at = m.received_at AND src.raw_ref = m.raw_ref \
                   AND src.message_id = m.message_id AND src.body_text = m.body_text \
                 WHERE j.mailbox_id = 9345021 AND j.datatype = 'email' AND t.name = 'Sent' \
                 ORDER BY mt.imap_uid",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 3);
        let mut ids = std::collections::HashSet::from([9345101_i64, 9345102]);
        for (idx, row) in rows.iter().enumerate() {
            assert_eq!(row.get::<_, &str>(0), "created");
            assert!(ids.insert(row.get::<_, i64>(1)));
            assert_eq!(row.get::<_, i64>(2), [9345101, 9345102, 9345101][idx]);
            assert_eq!(row.get::<_, i64>(3), idx as i64 + 1);
        }
        let effects = owner
            .query_one(
                "SELECT used_bytes, jmap_email_state, \
                   (SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id = 9345021 \
                     AND actor_user_id = 9345011 AND action = 'imap_copy') \
                 FROM mailboxes WHERE id = 9345021",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(effects.get::<_, i64>(0), 1200 + 2500 + 1200);
        assert_eq!(effects.get::<_, i64>(1), 3);
        assert_eq!(effects.get::<_, i64>(2), 2);

        client
            .send("a UID STORE 3 FLAGS.SILENT (\\Deleted)\r\n")
            .await;
        client.expect("mark source", "a OK STORE completed").await;
        client.send("b EXPUNGE\r\n").await;
        client.expect("source", "* 1 EXPUNGE").await;
        client.expect("seeded deleted UID 12", "* 3 EXPUNGE").await;
        client.expect("purge source", "b OK EXPUNGE completed").await;
        client.send("d SELECT Sent\r\n").await;
        client.expect("switch", peer::CLOSED).await;
        client
            .expect_all("Sent", peer::selected("d", false, 3, 1000, 4))
            .await;
        client.send("e UID FETCH 1:* (UID FLAGS)\r\n").await;
        client
            .expect("first", "* 1 FETCH (UID 1 FLAGS (\\Seen))")
            .await;
        client
            .expect("second", "* 2 FETCH (UID 2 FLAGS (\\Flagged))")
            .await;
        client
            .expect("repeat", "* 3 FETCH (UID 3 FLAGS (\\Seen))")
            .await;
        client.expect("survivors", "e OK FETCH completed").await;

        client
            .send("f UID STORE 2 FLAGS.SILENT (\\Seen \\Deleted)\r\n")
            .await;
        client.expect("mark copy", "f OK STORE completed").await;
        client.send("g EXPUNGE\r\n").await;
        client.expect("copy", "* 2 EXPUNGE").await;
        client.expect("purge copy", "g OK EXPUNGE completed").await;
        client.send("h SELECT INBOX\r\n").await;
        client.expect("switch back", peer::CLOSED).await;
        client
            .expect_all("Inbox", peer::selected("h", false, 4, 1111, 21))
            .await;
        client.send("i UID FETCH 5 (UID FLAGS)\r\n").await;
        client
            .expect("source", "* 1 FETCH (UID 5 FLAGS (\\Flagged))")
            .await;
        client.expect("source flags", "i OK FETCH completed").await;
        // The source also had a secondary label. Each surviving membership
        // contributes exactly its own read state and size after both purges.
        let rows = owner
            .query(
                "SELECT name, total_count, unread_count, size_bytes FROM tags \
                 WHERE mailbox_id = 9345021 AND name IN ('Inbox', 'Label', 'Sent') ORDER BY name",
                &[],
            )
            .await
            .unwrap();
        let counters: Vec<(&str, i32, i32, i64)> = rows
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
            .collect();
        assert_eq!(
            counters,
            [
                ("Inbox", 4, 3, 2500 + 77 + 4096 + 10),
                ("Label", 1, 1, 4096),
                ("Sent", 2, 0, 2400),
            ]
        );
    })
    .await;
}

#[tokio::test]
async fn copy_resolves_uid_modes_independently_and_allows_self_copy() {
    run_case("imap-copy-uid-modes", async |owner, client, _| {
        // Project has an orphan ledger entry, so SELECT falls back to message UIDs.
        // Inbox stays ready. Both first messages have deliberately divergent UIDs.
        owner
            .batch_execute(
                "UPDATE messages SET imap_uid = 17 \
                   WHERE mailbox_id = 9345021 AND id IN (9345101,9345109); \
                 INSERT INTO imap_membership_uid_ledger(tag_id,imap_uid,message_id,received_at,active) \
                   SELECT id,40,9345199,now(),true FROM tags \
                   WHERE mailbox_id = 9345021 AND name = 'Project'",
            )
            .await
            .unwrap();
        inbox(client).await;
        copy(client, "UID COPY 3 Project", "4444 3 41").await;
        client.send("p SELECT Project\r\n").await;
        client.expect("switch", peer::CLOSED).await;
        client
            .expect_all("Project", peer::selected("p", false, 3, 4444, 42))
            .await;
        copy(client, "UID COPY 17 Empty", "6666 17 1").await;
        client.send("q ENABLE QRESYNC\r\n").await;
        client.expect("enable", "* ENABLED QRESYNC CONDSTORE").await;
        client.expect("enable", "q OK ENABLE completed").await;
        copy(client, "UID COPY 17 Project", "4444 17 42").await;
    })
    .await;
}

#[tokio::test]
async fn move_reports_the_uid_visible_after_selecting_the_destination() {
    run_case("imap-move-uid-modes", async |owner, client, _| {
        // Only Project falls back to message UIDs. Its live message and
        // Inbox's UID 3 share message UID 17 across different folders.
        owner
            .batch_execute(
                "UPDATE messages SET imap_uid = 17 \
                   WHERE mailbox_id = 9345021 AND id IN (9345101,9345109); \
                 UPDATE tags SET imap_uid_next = 41 WHERE mailbox_id = 9345021 AND name = 'Project'; \
                 INSERT INTO imap_membership_uid_ledger(tag_id,imap_uid,message_id,received_at,active) \
                   SELECT id,40,9345199,now(),true FROM tags \
                   WHERE mailbox_id = 9345021 AND name = 'Project'",
            )
            .await
            .unwrap();
        inbox(client).await;
        client.send("x UID MOVE 3 Project\r\n").await;
        client.expect("ambiguous UID", "x NO MOVE failed").await;
        client.send("v UID FETCH 3 UID\r\n").await;
        client.expect("source retained", "* 1 FETCH (UID 3)").await;
        client.expect("fetch", "v OK FETCH completed").await;
        client.send("s SELECT Project\r\n").await;
        client.expect("switch", peer::CLOSED).await;
        client
            .expect_all("Project", peer::selected("s", false, 2, 4444, 41))
            .await;
        client.send("m UID MOVE 17 Empty\r\n").await;
        client
            .expect("mapping", "* OK [COPYUID 6666 17 1] MOVE completed")
            .await;
        client.expect("source", "* 2 EXPUNGE").await;
        client.expect("move", "m OK MOVE completed").await;
        client.send("d SELECT Empty\r\n").await;
        client.expect("switch", peer::CLOSED).await;
        client
            .expect_all("Empty", peer::selected("d", false, 1, 6666, 2))
            .await;
        client.send("f UID FETCH 1 UID\r\n").await;
        client.expect("addressable", "* 1 FETCH (UID 1)").await;
        client.expect("fetch", "f OK FETCH completed").await;
    })
    .await;
}

#[tokio::test]
async fn quota_failure_rolls_back_the_whole_copy_without_copyuid() {
    run_case("imap-copy-quota", async |owner, client, _| {
        owner
            .execute(
                "UPDATE mailboxes SET quota_bytes = 3699 WHERE id = 9345021",
                &[],
            )
            .await
            .unwrap();
        inbox(client).await;
        client.send("x COPY 1,bad Empty\r\n").await;
        client.expect("invalid", "x BAD Invalid sequence number").await;
        client.send("x UID COPY 3,4294967296 Empty\r\n").await;
        client.expect("oversized", "x BAD Invalid sequence number").await;
        client.send("x COPY 01 Empty\r\n").await;
        client.expect("leading zero", "x BAD Invalid sequence number").await;
        client.send("a UID COPY 12 Empty\r\n").await;
        client.expect("deleted", "a OK COPY completed").await;
        client.send("b COPY 1 Missing\r\n").await;
        client.expect("unknown", "b OK COPY completed").await;
        client.send("d UID COPY 3,5 Empty\r\n").await;
        client.expect("over quota", "d NO COPY failed").await;
        let row = owner
            .query_one(
                "SELECT mb.used_bytes, mb.jmap_email_state, t.total_count::bigint, t.imap_uid_next, \
                        (SELECT count(*) FROM mailbox_audit_log \
                          WHERE mailbox_id = mb.id AND action = 'imap_copy') \
                 FROM mailboxes mb JOIN tags t ON t.mailbox_id = mb.id \
                 WHERE mb.id = 9345021 AND t.name = 'Empty'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, i64>(0), 0);
        assert_eq!(row.get::<_, i64>(1), 0);
        assert_eq!(row.get::<_, i64>(2), 0);
        assert_eq!(row.get::<_, i64>(3), 1);
        assert_eq!(row.get::<_, i64>(4), 0);
        copy(client, "UID COPY 3 Empty", "6666 3 1").await;
    })
    .await;
}

#[tokio::test]
async fn invalid_last_destination_uid_never_publishes_a_partial_copy() {
    run_case("imap-copy-uid-overflow", async |owner, client, _| {
        // Even a single allocation would push UIDNEXT outside the wire range.
        owner
            .execute(
                "UPDATE tags SET imap_uid_next = 4294967295 \
                 WHERE mailbox_id = 9345021 AND name = 'Empty'",
                &[],
            )
            .await
            .unwrap();
        inbox(client).await;
        client.send("a COPY 1:2 Empty\r\n").await;
        client.expect("UID overflow", "a NO COPY failed").await;
        client.send("u UID COPY 3 Empty\r\n").await;
        client.expect("UIDNEXT overflow", "u NO COPY failed").await;
        client.send("m UID MOVE 3 Empty\r\n").await;
        client.expect("no removal", "m NO MOVE failed").await;
        client.send("f UID FETCH 3 UID\r\n").await;
        client.expect("source retained", "* 1 FETCH (UID 3)").await;
        client.expect("fetch", "f OK FETCH completed").await;
        client.send("p APPEND Empty {1}\r\n").await;
        client.expect("literal", "+ Ready for literal data").await;
        client.send("x\r\n").await;
        client.expect("no APPENDUID", "p NO APPEND failed").await;
        client.send("b SELECT Empty\r\n").await;
        client.expect("switch", peer::CLOSED).await;
        client
            .expect_all("rollback", peer::selected("b", false, 0, 6666, 4294967295))
            .await;
    })
    .await;
}

#[tokio::test]
async fn copy_parses_one_destination_and_preserves_quoted_spaces() {
    run_case("imap-copy-destination", async |owner, client, _| {
        owner
            .batch_execute(
                r#"UPDATE tags SET name = 'Project Plan' WHERE mailbox_id = 9345021 AND name = 'Empty';
                   UPDATE tags SET name = 'Project  Plan' WHERE mailbox_id = 9345021 AND name = 'Dup';
                   UPDATE tags SET name = 'Quoted "Name" \path' WHERE mailbox_id = 9345021 AND name = 'Reports';"#,
            )
            .await
            .unwrap();
        inbox(client).await;
        for command in [
            "COPY 1 Project Plan",
            "COPY 1 \"Project Plan",
            "COPY 1 Project Plan\"",
            "COPY 1 \"Project\" Plan",
            "COPY 1 \"Project Plan\"extra",
            "COPY 1 \"Project\\q\"",
            "COPY 1 \"Project\\\"",
            "COPY 1 \"\"",
            "COPY 1 *",
            "UID COPY 3 \"Project Plan\" Empty",
        ] {
            client.send(format!("x {command}\r\n")).await;
            client.expect(command, "x BAD Invalid COPY destination").await;
        }
        copy(client, "COPY 1 \"Project  Plan\"", "7777 3 1").await;
        copy(client, "UID COPY 5 \"Project  Plan\"", "7777 5 2").await;
        copy(client, r#"COPY 1 "Quoted \"Name\" \\path""#, "8888 3 1").await;
        let row = owner
            .query_one(
                "SELECT t.total_count, t.imap_uid_next, mb.used_bytes, mb.jmap_email_state,
                        (SELECT count(*) FROM mailbox_audit_log
                          WHERE mailbox_id = mb.id AND action = 'imap_copy')
                   FROM mailboxes mb JOIN tags t ON t.mailbox_id = mb.id
                  WHERE mb.id = 9345021 AND t.name = 'Project Plan'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, i32>(0), 0);
        assert_eq!(row.get::<_, i64>(1), 1);
        assert_eq!(row.get::<_, i64>(2), 4900);
        assert_eq!(row.get::<_, i64>(3), 3);
        assert_eq!(row.get::<_, i64>(4), 3);
    })
    .await;
}

#[tokio::test]
async fn search_reply_headers_checks_verified_originals_and_retries_as_one_result() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    const INBOUND: &str = concat!(
        "From: bob@example.org\r\nReply-To: incoming@example.org\r\n",
        "References: <root@example.org>\r\nIn-Reply-To: <root@example.org>\r\n\r\nhello"
    );
    const UPLOAD: &str = "From: carol@example.net\r\nReply-To:\r\n\r\nReferences: body";
    let first = format!("inbound/{:x}", Sha256::digest(INBOUND.as_bytes()));
    let second = format!("blobs/{:x}", Sha256::digest(UPLOAD.as_bytes()));
    let attempts = Arc::new(AtomicUsize::new(0));
    let reads = Arc::new(AtomicUsize::new(0));
    let configure = |server: Server| {
        let first = first.clone();
        let second = second.clone();
        let attempts = attempts.clone();
        let reads = reads.clone();
        server.with_blob_reader(move |key, limit| {
            reads.fetch_add(1, Ordering::SeqCst);
            let result = if key == first {
                assert!(limit >= INBOUND.len());
                Ok(INBOUND.as_bytes().to_vec())
            } else {
                assert_eq!(key, second);
                assert!(limit >= UPLOAD.len());
                match attempts.fetch_add(1, Ordering::SeqCst) {
                    0 => Err("unavailable".to_owned()),
                    1 => Ok(UPLOAD.replace("body", "xxxx").into_bytes()),
                    _ => Ok(UPLOAD.as_bytes().to_vec()),
                }
            };
            Box::pin(async move { result })
        })
    };
    run_with_server(
        "imap-search-inbound",
        configure,
        async |owner, client, db| {
            // SMTP can store an empty projection even for an absent field.
            for (id, key, size) in [
                (9345101_i64, &first, INBOUND.len()),
                (9345102, &second, UPLOAD.len()),
            ] {
                let n = owner
                    .execute(
                        "UPDATE messages SET raw_ref=$1, size_bytes=$2, in_reply_to='',
                            references_hdr='', reply_to=NULL, is_read=false
                      WHERE mailbox_id=9345021 AND id=$3",
                        &[key, &(size as i64), &id],
                    )
                    .await
                    .unwrap();
                assert_eq!(n, 1);
            }
            owner
                .batch_execute(
                    "UPDATE messages SET raw_ref=E'Reply-To: inline@example.org\\r\\n\\r\\ntext'
                   WHERE mailbox_id=9345021 AND id=9345105;
                 UPDATE messages SET reply_to='' WHERE mailbox_id=9345021 AND id=9345108",
                )
                .await
                .unwrap();
            inbox(client).await;

            // SQL already decides UID 5 in both commands. No object request for it.
            for (query, expected) in [
                ("UID 3,11 HEADER Reply-To example.org", "* SEARCH 3 11"),
                ("OR UID 5 HEADER Reply-To incoming", "* SEARCH 3 5"),
            ] {
                client.send(format!("q UID SEARCH {query}\r\n")).await;
                client.expect(query, expected).await;
                client.expect(query, "q OK SEARCH completed").await;
            }
            assert_eq!(attempts.load(Ordering::SeqCst), 0);
            assert_eq!(reads.load(Ordering::SeqCst), 2);

            // The first row matches. A missing object or a digest mismatch on
            // the second row must withhold that match, including under NOT.
            for predicate in [r#"HEADER Reply-To """#, "NOT HEADER Reply-To absent"] {
                client.send(format!("b UID SEARCH {predicate}\r\n")).await;
                client.expect("no partial reply", "b NO Server error").await;
            }
            assert_eq!(attempts.load(Ordering::SeqCst), 2);
            for (query, expected) in [
                (r#"HEADER Reply-To """#, "* SEARCH 3 5 11 20"),
                (r#"NOT HEADER Reply-To """#, "* SEARCH 12 14"),
                (r#"HEADER In-Reply-To """#, "* SEARCH 3"),
                (r#"HEADER References """#, "* SEARCH 3"),
                ("HEADER References body", "* SEARCH"),
            ] {
                client.send(format!("q UID SEARCH {query}\r\n")).await;
                client.expect(query, expected).await;
                client.expect(query, "q OK SEARCH completed").await;
            }
            // session-seed.sql flags only UID 5 of this pair. Setup made
            // both unread. SEARCH and BODY.PEEK[] must preserve both flags.
            let originals = [(1, 3, "", INBOUND), (2, 5, r"\Flagged", UPLOAD)];
            client.send("p UID FETCH 3,5 (FLAGS BODY.PEEK[])\r\n").await;
            for (seq, uid, flags, literal) in originals {
                client
                    .expect(
                        "intact original",
                        &format!(
                            "* {seq} FETCH (UID {uid} FLAGS ({flags}) BODY[] {{{}}}\r\n{literal})",
                            literal.len()
                        ),
                    )
                    .await;
            }
            client.expect("peek", "p OK FETCH completed").await;
            client.send("v UID FETCH 3,5 FLAGS\r\n").await;
            for (seq, uid, flags, _) in originals {
                client
                    .expect(
                        "flags after peek",
                        &format!("* {seq} FETCH (UID {uid} FLAGS ({flags}))"),
                    )
                    .await;
            }
            client.expect("flags", "v OK FETCH completed").await;

            let prior = reads.load(Ordering::SeqCst);
            for bad in ["inbound/not-a-digest", "blobs/not-a-digest"] {
                owner
                    .execute(
                        "UPDATE messages SET raw_ref=$1 WHERE mailbox_id=9345021 AND id=9345105",
                        &[&bad],
                    )
                    .await
                    .unwrap();
                client
                    .send("n UID SEARCH UID 11 HEADER Reply-To \"\"\r\n")
                    .await;
                client.expect("bad key", "n NO Server error").await;
            }
            assert_eq!(reads.load(Ordering::SeqCst), prior);
            copy(client, "UID COPY 3 Empty", "6666 3 1").await;
            client.send("s SELECT Empty\r\n").await;
            client.expect("switch", peer::CLOSED).await;
            client
                .expect_all("copy", peer::selected("s", false, 1, 6666, 2))
                .await;
            let before = reads.load(Ordering::SeqCst);
            let hidden = owner
                .execute(
                    "UPDATE tags SET imap_expose=false WHERE mailbox_id=9345021 AND name='Empty'",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(hidden, 1);
            client
                .send("d UID SEARCH HEADER Reply-To incoming\r\n")
                .await;
            client.expect("hidden selection", "d NO Server error").await;
            assert_eq!(reads.load(Ordering::SeqCst), before);
            owner
                .execute(
                    "UPDATE tags SET imap_expose=true WHERE mailbox_id=9345021 AND name='Empty'",
                    &[],
                )
                .await
                .unwrap();
            client
                .send("y UID SEARCH HEADER Reply-To incoming\r\n")
                .await;
            client.expect("restored", "* SEARCH 1").await;
            client.expect("restored", "y OK SEARCH completed").await;
            assert_eq!(reads.load(Ordering::SeqCst), before + 1);

            // A fresh listener over the same database must re-read the copy.
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (stop, rx) = watch::channel(false);
            let new_server = Arc::new(configure(common::server(db, "plain")));
            let task = tokio::spawn(new_server.serve(listener, rx));
            let result = AssertUnwindSafe(async {
                let mut peer = Peer::connect(addr, "plain").await;
                peer.send("l LOGIN alice@imap3.test imap3-app-token-alice\r\n")
                    .await;
                peer.expect("login", &peer::login("l")).await;
                peer.send("s EXAMINE Empty\r\n").await;
                peer.expect_all("fresh", peer::selected("s", true, 1, 6666, 2))
                    .await;
                peer.send("q SEARCH HEADER References root\r\n").await;
                peer.expect("copy", "* SEARCH 1").await;
                peer.expect("copy", "q OK SEARCH completed").await;
                assert_eq!(reads.load(Ordering::SeqCst), before + 2);
            })
            .catch_unwind()
            .await;
            stop.send(true).unwrap();
            task.await.unwrap().unwrap();
            if let Err(err) = result {
                std::panic::resume_unwind(err);
            }
        },
    )
    .await;
}

#[tokio::test]
async fn search_reply_headers_bounds_the_aggregate_before_reading_objects() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    const BLOB: &str = "Reply-To: first@example.org\r\n\r\nhello";
    let key = format!("inbound/{:x}", Sha256::digest(BLOB.as_bytes()));
    let reads = Arc::new(AtomicUsize::new(0));
    let configure = |server: Server| {
        let expected = key.clone();
        let reads = reads.clone();
        server.with_blob_reader(move |requested, limit| {
            assert_eq!(requested, expected);
            assert!(limit >= BLOB.len());
            reads.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(BLOB.as_bytes().to_vec()) })
        })
    };
    run_with_server("imap-search-budget", configure, async |owner, client, _| {
        // One blob precedes enough individually legal 64 KiB inline headers
        // to exceed the shared 200,000,000-byte allowance. Store compressible
        // originals in PostgreSQL without sending them through the client.
        let inserted = owner
            .execute(
                "WITH seeded AS (
                   INSERT INTO messages(mailbox_id,folder_id,message_id,from_addr,thread_id,
                                        raw_ref,imap_uid,received_at)
                   SELECT t.mailbox_id,t.id,'<search-'||n||'@imap3.test>','sender@example.org',
                          'search-'||n,CASE WHEN n=1 THEN $1 ELSE
                            rpad(E'Reply-To: inline@example.org\\r\\nX: ',65532,'x')||E'\\r\\n\\r\\n'
                          END,n,TIMESTAMPTZ '2025-03-01 00:00:00+00' + n * INTERVAL '1 second'
                     FROM generate_series(1,3053) n CROSS JOIN tags t
                    WHERE t.mailbox_id=9345021 AND t.name='Dup'
                   RETURNING id,received_at,folder_id,imap_uid
                 )
                 INSERT INTO message_tags(message_id,received_at,tag_id,imap_uid,is_primary)
                   SELECT id,received_at,folder_id,imap_uid,true FROM seeded ORDER BY imap_uid",
                &[&key],
            )
            .await
            .unwrap();
        assert_eq!(inserted, 3053);
        owner
            .execute(
                "UPDATE tags SET imap_uid_next=3054 WHERE mailbox_id=9345021 AND name='Dup'",
                &[],
            )
            .await
            .unwrap();
        client.send("s EXAMINE Dup\r\n").await;
        client
            .expect_all("large", peer::selected("s", true, 3053, 7777, 3054))
            .await;
        client.send("b UID SEARCH HEADER Reply-To example.org\r\n").await;
        client.expect("budget", "b NO Server error").await;
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        client
            .send("q UID SEARCH UID 1,3053 HEADER Reply-To example.org\r\n")
            .await;
        client.expect("retry", "* SEARCH 1 3053").await;
        client.expect("retry", "q OK SEARCH completed").await;
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    })
    .await;
}

#[tokio::test]
async fn copy_and_fetch_preserve_complete_inbound_multipart_mime() {
    const WIRE: &str = concat!(
        "From: bob@example.org\r\nTo: alice@imap3.test\r\n",
        "Message-ID: <mid-3@imap3.test>\r\nSubject: Hello\r\nMIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=b\r\n\r\n",
        "--b\r\nContent-Type: text/plain\r\n\r\nbody\r\n",
        "--b\r\nContent-Type: application/octet-stream\r\n",
        "Content-Disposition: attachment; filename=\"part.bin\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\nAP+A\r\n--b--\r\n",
    );
    let key = format!("inbound/{:x}", Sha256::digest(WIRE.as_bytes()));
    let expected = key.clone();
    let configure = |server: Server| {
        server.with_blob_reader(move |requested, limit| {
            let valid = requested == expected && limit >= WIRE.len();
            Box::pin(async move {
                if valid {
                    Ok(WIRE.as_bytes().to_vec())
                } else {
                    Err("unexpected MIME key or limit".into())
                }
            })
        })
    };
    run_with_server(
        "imap-copy-multipart",
        configure,
        async |owner, client, _| {
            let size = WIRE.len() as i64;
            let n = owner
                .execute(
                    "UPDATE messages SET raw_ref = $1, size_bytes = $2, has_attachments = true,
                                     body_text = 'body'
                  WHERE mailbox_id = 9345021 AND id = 9345101",
                    &[&key, &size],
                )
                .await
                .unwrap();
            assert_eq!(n, 1);
            inbox(client).await;
            copy(client, "UID COPY 3 Empty", "6666 3 1").await;
            client.send("p SELECT Empty\r\n").await;
            client.expect("switch", peer::CLOSED).await;
            client
                .expect_all("Empty", peer::selected("p", false, 1, 6666, 2))
                .await;
            client.send("f UID FETCH 1 (UID BODY.PEEK[])\r\n").await;
            client
                .expect(
                    "entire multipart",
                    &format!("* 1 FETCH (UID 1 BODY[] {{{size}}}\r\n{WIRE})"),
                )
                .await;
            client.expect("FETCH", "f OK FETCH completed").await;
            let copies: i64 = owner
                .query_one(
                    "SELECT count(DISTINCT m.id) FROM messages m
                  WHERE m.mailbox_id = 9345021 AND m.raw_ref = $1 AND m.size_bytes = $2
                    AND m.has_attachments AND NOT EXISTS (SELECT FROM message_attachments a
                      WHERE (a.message_id, a.received_at) = (m.id, m.received_at))",
                    &[&key, &size],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(copies, 2);
        },
    )
    .await;
}

#[tokio::test]
async fn copied_submission_fetches_verified_mime_after_sent_purge() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // RFC 3501 §§6.4.5, 6.4.7. The attachment only exists in the SMTP
    // submission object. The text projection cannot reproduce these bytes.
    const WIRE: &str = concat!(
        "From: alice@imap3.test\r\nTo: bob@example.org\r\n",
        "Message-ID: <sent@imap3.test>\r\nSubject: Sent file\r\nMIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=sent\r\n\r\n",
        "--sent\r\nContent-Type: text/plain\r\n\r\nbody\r\n",
        "--sent\r\nContent-Type: application/octet-stream\r\n",
        "Content-Disposition: attachment; filename=\"part.bin\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\nAP+A\r\n--sent--\r\n",
    );
    let key = format!("blobs/{:x}", Sha256::digest(WIRE.as_bytes()));
    let expected = key.clone();
    let attempts = Arc::new(AtomicUsize::new(0));
    let reads = attempts.clone();
    let configure = |server: Server| {
        server.with_blob_reader(move |requested, limit| {
            assert_eq!(requested, expected);
            assert!(limit >= WIRE.len());
            let attempt = reads.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                match attempt {
                    0 => Err("missing original".into()),
                    1 => Ok(WIRE.replace("AP+A", "AP+B").into_bytes()),
                    _ => Ok(WIRE.as_bytes().to_vec()),
                }
            })
        })
    };
    run_with_server("imap-copy-submission", configure, async |owner, client, _| {
        let size = WIRE.len() as i64;
        // Match the historical session fixtures. COPY applies the default
        // 30-day retention period from INTERNALDATE, including during cleanup.
        let source: i64 = owner
            .query_one(
                "INSERT INTO messages(mailbox_id,folder_id,imap_uid,message_id,thread_id,
                     from_addr,subject,body_text,raw_ref,size_bytes,has_attachments,is_read,sent_at,received_at)
                 SELECT mailbox_id,id,7,'<sent@imap3.test>','sent','alice@imap3.test',
                        'Sent file','body',$1,$2,true,true,'2025-03-15 10:00:00+00','2025-03-15 10:00:00+00'
                   FROM tags WHERE mailbox_id=9345021 AND name='Sent' RETURNING id",
                &[&key, &size],
            )
            .await
            .unwrap()
            .get(0);
        owner
            .execute(
                "INSERT INTO message_tags(message_id,received_at,tag_id,is_primary,imap_uid)
                 SELECT id,received_at,folder_id,true,imap_uid FROM messages
                  WHERE mailbox_id=9345021 AND id=$1",
                &[&source],
            )
            .await
            .unwrap();
        owner
            .execute("UPDATE mailboxes SET used_bytes=$1 WHERE id=9345021", &[&size])
            .await
            .unwrap();
        client.send("s SELECT Sent\r\n").await;
        client
            .expect_all("Sent", peer::selected("s", false, 1, 1000, 8))
            .await;
        copy(client, "COPY 1 Empty", "6666 7 1").await;
        copy(client, "UID COPY 7 Empty", "6666 7 2").await;
        client.send("d UID STORE 7 +FLAGS.SILENT (\\Deleted)\r\n").await;
        client.expect("mark Sent", "d OK STORE completed").await;
        client.send("x EXPUNGE\r\n").await;
        client.expect("Sent", "* 1 EXPUNGE").await;
        client.expect("purge", "x OK EXPUNGE completed").await;
        let retained: bool = owner
            .query_one(
                "SELECT used_bytes=2*$2::bigint
                    AND NOT EXISTS (SELECT FROM messages WHERE mailbox_id=9345021 AND id=$3)
                    AND NOT EXISTS (SELECT FROM orphaned_message_blobs WHERE raw_ref=$1)
                    AND (SELECT count(DISTINCT m.id)=2 FROM messages m
                         JOIN message_retention_tags r ON (r.message_id,r.received_at)=(m.id,m.received_at)
                         JOIN retention_policies p ON p.id=r.policy_id AND p.domain_id IS NULL
                           AND p.is_default AND p.action='delete' AND p.retain_days=30
                         WHERE m.mailbox_id=9345021 AND m.raw_ref=$1 AND m.size_bytes=$2
                           AND m.received_at='2025-03-15 10:00:00+00' AND m.sent_at=m.received_at
                           AND r.expires_at='2025-04-14 10:00:00+00' AND r.expires_at<now()
                           AND m.has_attachments AND NOT EXISTS (SELECT FROM message_attachments a
                             WHERE (a.message_id,a.received_at)=(m.id,m.received_at)))
                   FROM mailboxes WHERE id=9345021",
                &[&key, &size, &source],
            )
            .await
            .unwrap()
            .get(0);
        assert!(retained);
        assert_eq!(attempts.load(Ordering::SeqCst), 0);
        client.send("e SELECT Empty\r\n").await;
        client.expect("switch", peer::CLOSED).await;
        client
            .expect_all("copies", peer::selected("e", false, 2, 6666, 3))
            .await;
        client.send("u UID STORE 1 -FLAGS.SILENT (\\Seen)\r\n").await;
        client.expect("mark unread", "u OK STORE completed").await;
        for fault in ["missing object", "same-size corruption"] {
            client.send("f UID FETCH 1 BODY[]\r\n").await;
            client.expect(fault, "f NO Server error").await;
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        client
            .send("r UID FETCH 1:2 (FLAGS BODY.PEEK[] BODY.PEEK[2] RFC822.SIZE)\r\n")
            .await;
        for (uid, flags) in [(1, ""), (2, r"\Seen")] {
            client.expect("exact MIME, attachment and unchanged flags", &format!(
                "* {uid} FETCH (UID {uid} FLAGS ({flags}) BODY[] {{{size}}}\r\n{WIRE} BODY[2] {{4}}\r\nAP+A RFC822.SIZE {size})"
            )).await;
        }
        client.expect("retry", "r OK FETCH completed").await;
    })
    .await;
}

#[tokio::test]
async fn deleted_rows_keep_their_positions_and_star_before_copy_filtering() {
    run_case("imap-copy-sequences", async |owner, client, _| {
        inbox(client).await;
        client.send("p COPY 4 Empty\r\n").await;
        client
            .expect("deleted position", "p OK COPY completed")
            .await;
        copy(client, "COPY 5 Empty", "6666 14 1").await;
        client
            .send("d UID STORE 20 +FLAGS.SILENT (\\Deleted)\r\n")
            .await;
        client.expect("mark final", "d OK STORE completed").await;
        for command in ["COPY * Empty", "UID COPY * Empty"] {
            client.send(format!("s {command}\r\n")).await;
            client.expect(command, "s OK COPY completed").await;
        }
        copy(client, "COPY *:4,5 Empty", "6666 14 2").await;
        let row = owner
            .query_one(
                "SELECT count(*), count(DISTINCT m.id), bool_and(m.raw_ref = 'imap3/7'),
                        (SELECT count(*) FROM mailbox_audit_log
                          WHERE mailbox_id = 9345021 AND action = 'imap_copy')
                   FROM messages m JOIN tags t ON t.id = m.folder_id AND t.mailbox_id = m.mailbox_id
                  WHERE m.mailbox_id = 9345021 AND t.name = 'Empty'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, i64>(0), 2);
        assert_eq!(row.get::<_, i64>(1), 2);
        assert!(row.get::<_, bool>(2));
        assert_eq!(row.get::<_, i64>(3), 2);
    })
    .await;
}

// Observe a real wait on the competing transaction before releasing it.
// There is no scheduling assumption or fixed delay between the writers.
async fn wait_for_copy(owner: &Client, blocker: i32) {
    wait_for_statement(owner, blocker, "%public.imap_batch_copy(%").await;
}

async fn wait_for_statement(owner: &Client, blocker: i32, query: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let waiting: bool = owner
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                       WHERE datname = current_database() AND usename = 'setjoin_app'
                         AND state = 'active' AND query LIKE $2
                         AND $1 = ANY(pg_blocking_pids(pid)))",
                    &[&blocker, &query],
                )
                .await
                .unwrap()
                .get(0);
            if waiting {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("listener must block behind the competing transaction");
}

#[tokio::test]
async fn concurrent_copy_rechecks_quota_and_only_committed_copies_consume_uids() {
    run_case("imap-copy-contention", async |owner, client, db| {
        inbox(client).await;
        owner.execute("UPDATE mailboxes SET quota_bytes = 3699 WHERE id = 9345021", &[]).await.unwrap();
        let mut app = db.connect_command().await.unwrap();
        let tx = app.transaction().await.unwrap();
        tx.batch_execute(
            "SET LOCAL app.current_mailbox_id = '9345021';
             SET LOCAL app.current_user_id = '9345011';
             SET LOCAL app.current_tenant_id = '9345001';",
        ).await.unwrap();
        let first = tx.query_one(
            "SELECT pg_backend_pid(), destination_uid, destination_id
               FROM public.imap_batch_copy(9345021,
                    (SELECT id FROM tags WHERE mailbox_id = 9345021 AND name = 'Inbox'),
                    (SELECT id FROM tags WHERE mailbox_id = 9345021 AND name = 'Empty'),
                    ARRAY[9345101]::bigint[], ARRAY['2025-03-04 10:20:30+00']::timestamptz[],
                    ARRAY[3]::bigint[])",
            &[],
        ).await.unwrap();
        assert_eq!(first.get::<_, i64>(1), 1);
        let id = first.get::<_, i64>(2);
        client.send("b UID COPY 5 Empty\r\n").await;
        wait_for_copy(owner, first.get(0)).await;
        let invisible: bool = owner.query_one(
            "SELECT mb.used_bytes = 0 AND mb.jmap_email_state = 0
                 AND t.imap_uid_next = 1 AND t.total_count = 0
                 AND NOT EXISTS (SELECT FROM messages WHERE mailbox_id = mb.id AND id = $1)
                 AND NOT EXISTS (SELECT FROM mailbox_audit_log WHERE mailbox_id = mb.id AND action = 'imap_copy')
               FROM mailboxes mb JOIN tags t ON t.mailbox_id = mb.id
              WHERE mb.id = 9345021 AND t.name = 'Empty'",
            &[&id],
        ).await.unwrap().get(0);
        assert!(invisible);
        tx.commit().await.unwrap();
        client.expect("losing writer", "b NO COPY failed").await;
        let committed: bool = owner.query_one(
            "SELECT mb.used_bytes = 1200 AND mb.jmap_email_state = 1
                 AND t.imap_uid_next = 2 AND t.total_count = 1
                 AND (SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id = mb.id AND action = 'imap_copy') = 1
                 AND (SELECT count(*) FROM jmap_changes_journal WHERE mailbox_id = mb.id AND datatype = 'email') = 1
                 AND EXISTS (SELECT FROM messages WHERE mailbox_id = mb.id AND id = $1 AND folder_id = t.id)
               FROM mailboxes mb JOIN tags t ON t.mailbox_id = mb.id
              WHERE mb.id = 9345021 AND t.name = 'Empty'",
            &[&id],
        ).await.unwrap().get(0);
        assert!(committed);
        owner.execute("UPDATE mailboxes SET quota_bytes = 3700 WHERE id = 9345021", &[]).await.unwrap();
        copy(client, "UID COPY 5 Empty", "6666 5 2").await;
    })
    .await;
}

#[tokio::test]
async fn concurrent_source_deletion_rejects_the_entire_selection() {
    run_case("imap-copy-stale-source", async |owner, client, db| {
        inbox(client).await;
        let mut other = db.connect().await.unwrap();
        let tx = other.transaction().await.unwrap();
        let blocker: i32 = tx.query_one(
            "UPDATE messages SET is_deleted = true, deleted_at = now()
              WHERE mailbox_id = 9345021 AND id = 9345102 RETURNING pg_backend_pid()",
            &[],
        ).await.unwrap().get(0);
        client.send("b COPY 1:2 Empty\r\n").await;
        wait_for_copy(owner, blocker).await;
        tx.commit().await.unwrap();
        client.expect("stale batch", "b NO COPY failed").await;
        let rolled_back: bool = owner.query_one(
            "SELECT mb.used_bytes = 0 AND mb.jmap_email_state = 0 AND t.imap_uid_next = 1 AND t.total_count = 0
                 AND NOT EXISTS (SELECT FROM mailbox_audit_log WHERE mailbox_id = mb.id AND action = 'imap_copy')
               FROM mailboxes mb JOIN tags t ON t.mailbox_id = mb.id
              WHERE mb.id = 9345021 AND t.name = 'Empty'",
            &[],
        ).await.unwrap().get(0);
        assert!(rolled_back);
        copy(client, "COPY 1:2 Empty", "6666 3 1").await;
    })
    .await;
}

#[tokio::test]
async fn replacing_a_delegate_grant_during_publication_revokes_the_old_copy() {
    run_case("imap-copy-grant-replaced", async |owner, _, db| {
        let grant = "INSERT INTO mailbox_delegates(mailbox_id, user_id, permission, granted_by)
                      VALUES (9345021, 9345012, 'full_access', 9345011) RETURNING grant_instance::text";
        let initial: String = owner.query_one(grant, &[]).await.unwrap().get(0);
        let mut other = db.connect().await.unwrap();
        let change = other.transaction().await.unwrap();
        let blocker: i32 = change.query_one(
            "SELECT pg_backend_pid(), pg_advisory_xact_lock(public.blob_gc_lock_key(m.raw_ref))
               FROM messages m WHERE m.mailbox_id = 9345021 AND m.id = 9345101",
            &[],
        ).await.unwrap().get(0);

        let mut app = db.connect_command().await.unwrap();
        let tx = app.transaction().await.unwrap();
        tx.batch_execute(
            "SET LOCAL app.current_mailbox_id = '9345021';
             SET LOCAL app.current_user_id = '9345012';
             SET LOCAL app.current_tenant_id = '9345001';",
        ).await.unwrap();
        let sql = "SELECT destination_id FROM public.imap_batch_copy(9345021, $1, $2,
                        ARRAY[9345101]::bigint[], ARRAY['2025-03-04 10:20:30+00']::timestamptz[],
                        ARRAY[3]::bigint[])";
        let tags = owner.query_one(
            "SELECT get_tag_id('Inbox', 9345021), get_tag_id('Empty', 9345021)", &[],
        ).await.unwrap();
        let src: i64 = tags.get(0);
        let dst: i64 = tags.get(1);
        let copy = async { tx.query_one(sql, &[&src, &dst]).await };
        let replace = async {
            wait_for_copy(owner, blocker).await;
            let n = change.execute(
                "DELETE FROM mailbox_delegates
                  WHERE mailbox_id = 9345021 AND user_id = 9345012 AND permission = 'full_access'
                    AND grant_instance::text = $1",
                &[&initial],
            ).await.unwrap();
            assert_eq!(n, 1);
            let replacement: String = change.query_one(grant, &[]).await.unwrap().get(0);
            assert_ne!(initial, replacement);
            change.commit().await.unwrap();
        };
        let (result, ()) = tokio::join!(copy, replace);
        let err = result.unwrap_err();
        assert_eq!(err.code(), Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE));
        tx.rollback().await.unwrap();
        let unchanged: bool = owner.query_one(
            "SELECT mb.used_bytes = 0 AND mb.jmap_email_state = 0 AND t.imap_uid_next = 1 AND t.total_count = 0
                 AND NOT EXISTS (SELECT FROM mailbox_audit_log WHERE mailbox_id = mb.id AND action = 'imap_copy')
               FROM mailboxes mb JOIN tags t ON t.mailbox_id = mb.id
              WHERE mb.id = 9345021 AND t.id = $1",
            &[&dst],
        ).await.unwrap().get(0);
        assert!(unchanged);
    })
    .await;
}

#[tokio::test]
async fn destination_renamed_while_copy_waits_rolls_back_after_uid_allocation() {
    run_case("imap-copy-stale-name", async |owner, client, db| {
        inbox(client).await;
        let mut other = db.connect().await.unwrap();
        let rename = other.transaction().await.unwrap();
        let blocker: i32 = rename
            .query_one(
                "UPDATE tags SET name = 'Renamed'
                  WHERE mailbox_id = 9345021 AND name = 'Empty' RETURNING pg_backend_pid()",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        client.send("r UID COPY 3 Empty\r\n").await;
        wait_for_copy(owner, blocker).await;
        rename.commit().await.unwrap();
        client.expect("stale name", "r NO COPY failed").await;
        let intact: bool = owner
            .query_one(
                "SELECT mb.used_bytes = 0 AND mb.jmap_email_state = 0
                     AND t.imap_uid_next = 1 AND t.total_count = 0
                     AND NOT EXISTS (SELECT FROM mailbox_audit_log
                                      WHERE mailbox_id = mb.id AND action = 'imap_copy')
                     AND NOT EXISTS (SELECT FROM imap_membership_uid_ledger WHERE tag_id = t.id)
                   FROM mailboxes mb JOIN tags t ON t.mailbox_id = mb.id
                  WHERE mb.id = 9345021 AND t.name = 'Renamed'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert!(intact);
        copy(client, "UID COPY 3 Renamed", "6666 3 1").await;
    })
    .await;
}

#[tokio::test]
async fn hierarchy_copy_and_move_recheck_name_after_waiting_for_mailbox_lock() {
    run_case("imap-transfer-stale-chain", async |owner, client, db| {
        inbox(client).await;
        let mut other = db.connect().await.unwrap();
        for (verb, old, new, statement) in [
            ("COPY", "Project", "Renamed", "%public.imap_batch_copy(%"),
            ("MOVE", "Renamed", "Current", "%FROM mailboxes WHERE id = $1 AND user_id = $2%FOR UPDATE%"),
        ] {
            let txn = other.transaction().await.unwrap();
            let blocker: i32 = txn.query_one(
                "SELECT pg_backend_pid() FROM mailboxes WHERE id = 9345021 FOR UPDATE", &[],
            ).await.unwrap().get(0);
            client.send(format!("x UID {verb} 3,5 {old}/Sub\r\n")).await;
            wait_for_statement(owner, blocker, statement).await;
            assert_eq!(txn.execute(
                "UPDATE tags SET name = $1 WHERE mailbox_id = 9345021 AND name = $2",
                &[&new, &old],
            ).await.unwrap(), 1);
            txn.commit().await.unwrap();
            client.expect("no COPYUID or removals", &format!("x NO {verb} failed")).await;
            let intact: bool = owner.query_one(
                "SELECT mb.used_bytes=0 AND mb.jmap_email_state=0 AND mb.jmap_tag_state=0
                   AND t.imap_uid_next=1 AND t.total_count=0 AND t.unread_count=0
                   AND (SELECT count(*) FROM messages WHERE mailbox_id=mb.id)=8
                   AND NOT EXISTS (SELECT FROM imap_membership_uid_ledger WHERE tag_id=t.id)
                   AND NOT EXISTS (SELECT FROM mailbox_audit_log WHERE mailbox_id=mb.id)
                   AND NOT EXISTS (SELECT FROM jmap_changes_journal WHERE mailbox_id=mb.id AND datatype='email')
                   FROM mailboxes mb JOIN tags t ON t.mailbox_id=mb.id
                  WHERE mb.id=9345021 AND t.name='Sub'", &[],
            ).await.unwrap().get(0);
            assert!(intact, "{verb} must not commit a partial batch");
            client.send("u UID SEARCH ALL\r\n").await;
            client.expect("source view", "* SEARCH 3 5 11 12 14 20").await;
            client.expect("selection kept", "u OK SEARCH completed").await;
        }
        copy(client, "UID COPY 3,5 Current/Sub", "3333 3,5 1,2").await;
        client.send("r UID MOVE 5 Current/Sub\r\n").await;
        client.expect("retry", "* OK [COPYUID 3333 5 3] MOVE completed").await;
        client.expect("retry", "* 2 EXPUNGE").await;
        client.expect("retry", "r OK MOVE completed").await;
    }).await;
}

#[tokio::test]
async fn hierarchy_transfers_through_quoted_aliases_and_tracks_parent_rename() {
    run_case("imap-transfer-path", async |owner, client, _| {
        inbox(client).await;
        // The factory alias contains a literal slash, without a parent tag.
        client.send("m UID MOVE 5 \"[Gmail]/Trash\"\r\n").await;
        client.expect("factory alias", "* OK [COPYUID 1000 5 1] MOVE completed").await;
        client.expect("removed", "* 2 EXPUNGE").await;
        client.expect("moved", "m OK MOVE completed").await;
        owner.execute(
            r#"UPDATE tags SET parent_id=get_tag_id('Project',9345021), imap_name='Bin  "A" \x'
                WHERE mailbox_id=9345021 AND name='Trash'"#, &[],
        ).await.unwrap();
        const PATH: &str = r#""Project/Bin  \"A\" \\x""#;
        for malformed in [r#""Project/Bin\q""#, r#""Project/Bin" extra"#, r#""Trash"junk"#] {
            client.send(format!("x UID MOVE 3 {malformed}\r\n")).await;
            client.expect("malformed name", "x BAD Invalid MOVE destination").await;
        }
        copy(client, &format!("COPY 1 {PATH}"), "1000 3 2").await;
        client.send(format!("n MOVE 1 {PATH}\r\n")).await;
        client.expect("nested alias", "* OK [COPYUID 1000 3 3] MOVE completed").await;
        client.expect("removed", "* 1 EXPUNGE").await;
        client.expect("moved", "n OK MOVE completed").await;
        client.send("z RENAME Project \"New Parent\"\r\n").await;
        client.expect("renamed ancestor", "z OK RENAME completed").await;
        client.send(format!("t STATUS {PATH} (MESSAGES)\r\n")).await;
        client.expect("old path unavailable", "t NO No such mailbox").await;
        for verb in ["MOVE", "COPY"] {
            client.send(format!("x {verb} 1 {PATH}\r\n")).await;
            client.expect("unknown path is a no-op", &format!("x OK {verb} completed")).await;
        }
        client.send("s SELECT \"New Parent/Bin  \\\"A\\\" \\\\x\"\r\n").await;
        client.expect("switch", peer::CLOSED).await;
        client.expect_all("same tag", peer::selected("s", false, 3, 1000, 4)).await;
        client.send("h UID SEARCH ALL\r\n").await;
        client.expect("no duplicate transfer", "* SEARCH 1 2 3").await;
        client.expect("search", "h OK SEARCH completed").await;
        let rows = owner.query(
            "SELECT mt.imap_uid, m.id, m.message_id, t.name FROM messages m
             JOIN message_tags mt ON (mt.message_id,mt.received_at)=(m.id,m.received_at) AND mt.is_primary
             JOIN tags t ON t.id=mt.tag_id AND t.mailbox_id=m.mailbox_id
             WHERE m.mailbox_id=9345021 AND t.exclusive_group='location' AND t.name='Trash'
             ORDER BY mt.imap_uid", &[],
        ).await.unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].get::<_, i64>(1), 9345102);
        assert_ne!(rows[1].get::<_, i64>(1), 9345101);
        assert_eq!(rows[1].get::<_, &str>(2), "<mid-3@imap3.test>");
        assert_eq!(rows[2].get::<_, i64>(1), 9345101);
    }).await;
}

// RFC 9051 §2.3.1.2 and §6.4.8. Skipping a \Deleted target must never
// redirect its sequence number (or '*') to the next live message.
async fn inbox_with_deleted_endpoints(client: &mut Peer) {
    inbox(client).await;
    client.send("p UID MOVE 11:3,5 Dup\r\n").await;
    client
        .expect("prefix", "* OK [COPYUID 7777 3,5,11 1,2,3] MOVE completed")
        .await;
    for _ in 0..3 {
        client.expect("prefix removal", "* 1 EXPUNGE").await;
    }
    client.expect("prefix", "p OK MOVE completed").await;
    client
        .send("d UID STORE 20 +FLAGS.SILENT (\\Deleted)\r\n")
        .await;
    client.expect("mark last", "d OK STORE completed").await;
    client.send("u UID SEARCH ALL\r\n").await;
    client.expect("full view", "* SEARCH 12 14 20").await;
    client.expect("full view", "u OK SEARCH completed").await;
    client.send("v UID SEARCH DELETED\r\n").await;
    client.expect("deleted endpoints", "* SEARCH 12 20").await;
    client
        .expect("deleted endpoints", "v OK SEARCH completed")
        .await;
}

#[tokio::test]
async fn move_resolves_positions_before_skipping_deleted_targets() {
    run_case("imap-move-sequences", async |owner, client, _| {
        inbox_with_deleted_endpoints(client).await;
        // The live bytes already fill the mailbox. Moving a membership is free.
        owner
            .execute(
                "UPDATE mailboxes SET used_bytes = 7973, quota_bytes = 7973 WHERE id = 9345021",
                &[],
            )
            .await
            .unwrap();
        for command in ["MOVE 1", "MOVE *", "UID MOVE *", "UID MOVE 4294967295:*"] {
            client.send(format!("n {command} Empty\r\n")).await;
            client.expect(command, "n OK MOVE completed").await;
        }
        for command in [
            "MOVE 2,3:",
            "MOVE 2,01",
            "UID MOVE 14,0",
            "UID MOVE 14,4294967296",
        ] {
            client.send(format!("x {command} Empty\r\n")).await;
            client
                .expect(command, "x BAD Invalid sequence number")
                .await;
        }

        client.send("m MOVE 3:2,2 Empty\r\n").await;
        client
            .expect("only UID 14", "* OK [COPYUID 6666 14 1] MOVE completed")
            .await;
        client.expect("original position", "* 2 EXPUNGE").await;
        client.expect("move", "m OK MOVE completed").await;
        client.send("r MOVE 3:2,2 Empty\r\n").await;
        client.expect("retry", "r OK MOVE completed").await;
        client.send("a UID SEARCH ALL\r\n").await;
        client.expect("both marks retained", "* SEARCH 12 20").await;
        client.expect("source", "a OK SEARCH completed").await;

        // Three prefix removals, one STORE and exactly one new source removal.
        let committed: bool = owner
            .query_one(
                "SELECT mb.used_bytes = mb.quota_bytes AND mb.used_bytes = 7973
                    AND mb.jmap_email_state = 5 AND dest.total_count = 1 AND dest.imap_uid_next = 2
                    AND mt.imap_uid = 1 AND m.id = 9345107 AND NOT m.is_deleted
                    AND j.entity_id = m.id AND j.op = 'updated' AND j.imap_uid = 14
                    AND j.collection_id = src.id
               FROM mailboxes mb
               JOIN tags src ON src.mailbox_id = mb.id AND src.name = 'Inbox'
               JOIN tags dest ON dest.mailbox_id = mb.id AND dest.name = 'Empty'
               JOIN message_tags mt ON mt.tag_id = dest.id AND mt.is_primary
               JOIN messages m ON (m.id,m.received_at) = (mt.message_id,mt.received_at)
                              AND m.mailbox_id = mb.id
               JOIN jmap_changes_journal j ON j.mailbox_id = mb.id AND j.datatype = 'email'
                                           AND j.state_seq > 4
              WHERE mb.id = 9345021",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert!(committed);
    })
    .await;
}

#[tokio::test]
async fn uid_move_star_and_vanished_use_the_full_selected_view() {
    run_case("imap-uid-move-star", async |_, client, _| {
        inbox_with_deleted_endpoints(client).await;
        client.send("q ENABLE QRESYNC\r\n").await;
        client.expect("enable", "* ENABLED QRESYNC CONDSTORE").await;
        client.expect("enable", "q OK ENABLE completed").await;
        client.send("n UID MOVE * Sent\r\n").await;
        client
            .expect("deleted last UID", "n OK MOVE completed")
            .await;
        client.send("m UID MOVE *:13,14:20,14 Sent\r\n").await;
        client
            .expect("overlap", "* OK [COPYUID 1000 14 1] MOVE completed")
            .await;
        client.expect("only the moved UID", "* VANISHED 14").await;
        client.expect("move", "m OK MOVE completed").await;
        client.send("r UID MOVE *:13,14:20,14 Sent\r\n").await;
        client.expect("retry", "r OK MOVE completed").await;
    })
    .await;
}

#[tokio::test]
async fn move_rechecks_live_targets_after_a_concurrent_deletion() {
    run_case("imap-move-stale-source", async |owner, client, db| {
        inbox(client).await;
        let mut other = db.connect().await.unwrap();
        let tx = other.transaction().await.unwrap();
        // Removing a membership lets MOVE take the mailbox lock and read
        // the old snapshot. The source recheck must wait on this exact row.
        let blocker: i32 = tx
            .query_one(
                "DELETE FROM message_tags mt USING messages m, tags t
                  WHERE (mt.message_id, mt.received_at) = (m.id, m.received_at)
                    AND m.mailbox_id = 9345021 AND m.id = 9345107
                    AND t.mailbox_id = m.mailbox_id AND t.name = 'Inbox' AND t.id = mt.tag_id
                    AND mt.is_primary AND mt.imap_uid = 14 RETURNING pg_backend_pid()",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        // Positions 3..5 contain UIDs 11, 12 (already deleted) and 14 (changing).
        client.send("b MOVE 5:3 Empty\r\n").await;
        wait_for_statement(owner, blocker, "%FOR UPDATE OF m, mt%").await;
        tx.commit().await.unwrap();
        client.expect("stale batch", "b NO MOVE failed").await;
        let intact: bool = owner
            .query_one(
                "SELECT mb.jmap_email_state = 0 AND t.imap_uid_next = 1 AND t.total_count = 0
                    AND NOT EXISTS (SELECT FROM jmap_changes_journal WHERE mailbox_id = mb.id)
                    AND NOT EXISTS (SELECT FROM mailbox_audit_log
                                     WHERE mailbox_id = mb.id AND action = 'imap_move')
               FROM mailboxes mb JOIN tags t ON t.mailbox_id = mb.id
              WHERE mb.id = 9345021 AND t.name = 'Empty'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert!(intact);
        // UID 20 now occupies position 5. Retry the original targets by UID.
        client.send("r UID MOVE 14:11 Empty\r\n").await;
        client
            .expect("retry", "* OK [COPYUID 6666 11 1] MOVE completed")
            .await;
        client.expect("only UID 11", "* 3 EXPUNGE").await;
        client.expect("retry", "r OK MOVE completed").await;
        client.send("u UID SEARCH ALL\r\n").await;
        client
            .expect("surviving source UIDs", "* SEARCH 3 5 12 20")
            .await;
        client.expect("source", "u OK SEARCH completed").await;
    })
    .await;
}

#[tokio::test]
async fn move_observes_a_concurrent_deleted_mark_before_selection() {
    run_case(
        "imap-move-mark-before-selection",
        async |owner, client, db| {
            inbox(client).await;
            let mut other = db.connect().await.unwrap();
            let tx = other.transaction().await.unwrap();
            // V029 recoverable_item_capture takes FOR SHARE on the mailbox for
            // is_deleted updates. MOVE therefore waits before reading positions.
            let blocker: i32 = tx
                .query_one(
                    "UPDATE messages SET is_deleted = true
                  WHERE mailbox_id = 9345021 AND id = 9345107 RETURNING pg_backend_pid()",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            client.send("b MOVE 5:3 Empty\r\n").await;
            wait_for_statement(
                owner,
                blocker,
                "%FROM mailboxes WHERE id = $1 AND user_id = $2%FOR UPDATE%",
            )
            .await;
            tx.commit().await.unwrap();
            client
                .expect("committed mark", "* OK [COPYUID 6666 11 1] MOVE completed")
                .await;
            client.expect("only UID 11", "* 3 EXPUNGE").await;
            client.expect("move", "b OK MOVE completed").await;
            client.send("d UID SEARCH DELETED\r\n").await;
            client.expect("both marks retained", "* SEARCH 12 14").await;
            client.expect("deleted", "d OK SEARCH completed").await;
            client.send("u UID SEARCH ALL\r\n").await;
            client
                .expect("UID 20 not pulled forward", "* SEARCH 3 5 12 14 20")
                .await;
            client.expect("source", "u OK SEARCH completed").await;
        },
    )
    .await;
}
