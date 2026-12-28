//! Exercise COPY through the app listener and verify the committed identities as owner.
use crate::common::{self, peer, peer::Peer};
use futures_util::FutureExt;
use setjoin_conformance::harness::Db;
use std::{net::Ipv4Addr, panic::AssertUnwindSafe, sync::Arc};
use tokio::{net::TcpListener, sync::watch};
use tokio_postgres::Client;

async fn run_case(name: &str, exercise: impl AsyncFnOnce(&Client, &mut Peer)) {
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
    let task = tokio::spawn(Arc::new(common::server(&db, "plain")).serve(listener, rx));
    let outcome = AssertUnwindSafe(async {
        let mut client = Peer::connect(addr, "plain").await;
        client
            .send("l LOGIN alice@imap3.test imap3-app-token-alice\r\n")
            .await;
        client.expect("login", &peer::login("l")).await;
        exercise(&owner, &mut client).await;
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
    run_case("imap-copy-lifecycle", async |owner, client| {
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
    })
    .await;
}

#[tokio::test]
async fn copy_resolves_uid_modes_independently_and_allows_self_copy() {
    run_case("imap-copy-uid-modes", async |owner, client| {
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
async fn quota_failure_rolls_back_the_whole_copy_without_copyuid() {
    run_case("imap-copy-quota", async |owner, client| {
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
    run_case("imap-copy-uid-overflow", async |owner, client| {
        // Only the first allocation fits an IMAP nz-number.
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
        client.send("b SELECT Empty\r\n").await;
        client.expect("switch", peer::CLOSED).await;
        client
            .expect_all("rollback", peer::selected("b", false, 0, 6666, 4294967295))
            .await;
    })
    .await;
}
