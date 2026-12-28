//! Independent socket and committed-state checks for CLOSE and APPEND.
use super::start;
use crate::common::{peer, serial, server};
use futures_util::FutureExt;
use setjoin_conformance::harness::Db;
use std::panic::AssertUnwindSafe;
use tokio_postgres::Client;

#[path = "../../../../bins/setjoind/tests/common/drive_commit.rs"]
mod commit;
use commit::CommitCut;

const CLEANUP: &str = include_str!("../oracle/session-cleanup.sql");

// The fault proxy accepts one connection. Put the same disposable app endpoint
// second so the client can inspect the selection and retry on a fresh lease.
fn reconnect_dsn(proxied: &str, original: &str) -> String {
    let config: tokio_postgres::Config = original.parse().unwrap();
    let host = match config.get_hosts().first() {
        Some(tokio_postgres::config::Host::Tcp(host)) => host.as_str(),
        None => "127.0.0.1",
        _ => panic!("CLOSE fault fixture requires TCP"),
    };
    let port = config.get_ports().first().copied().unwrap_or(5432);
    let (first, tail) = proxied.split_once(" port=").unwrap();
    let (first_port, options) = tail.split_once(' ').unwrap_or((tail, ""));
    format!("{first},{host} port={first_port},{port} {options}")
}

async fn exercise(
    case: &str,
    cut: Option<CommitCut>,
    check: impl AsyncFnOnce(&Client, &mut peer::Peer),
) {
    let mut db = Db::for_case(case).expect("disposable PostgreSQL");
    serial().await;
    let owner = db.connect().await.unwrap();
    for sql in [CLEANUP, include_str!("../oracle/session-seed.sql")] {
        owner.batch_execute(sql).await.unwrap();
    }
    let proxy = if let Some(cut) = cut {
        // A standard account password avoids app-password bookkeeping writes.
        // The first read-write transaction through the proxy must be the purge.
        let hashes: serde_json::Value =
            serde_json::from_str(include_str!("../oracle/password-hashes.json")).unwrap();
        owner
            .execute(
                "UPDATE users SET password_hash = $1 WHERE id = 9345011 AND domain_id = 9345001",
                &[&hashes["standard"].as_str().unwrap()],
            )
            .await
            .unwrap();
        let (dsn, task) = commit::commit_cut_proxy(db.app_dsn(), cut).await;
        db.app = Some(reconnect_dsn(&dsn, db.app_dsn()));
        Some(task)
    } else {
        None
    };
    let running = start(server(&db, "plain")).await;
    let result = AssertUnwindSafe(async {
        let mut client = peer::Peer::connect(running.addr, "plain").await;
        let password = if cut.is_some() {
            "IMAP1-correct-password!"
        } else {
            "imap3-app-token-alice"
        };
        client
            .send(format!("a LOGIN alice@imap3.test {password}\r\n"))
            .await;
        client.expect("login", &peer::login("a")).await;
        check(&owner, &mut client).await;
    })
    .catch_unwind()
    .await;
    running.finish().await;
    owner
        .execute(
            "UPDATE messages SET held = FALSE WHERE id = 9345106 AND mailbox_id = 9345021 AND held",
            &[],
        )
        .await
        .unwrap();
    owner.batch_execute(CLEANUP).await.unwrap();
    if let Some(task) = proxy {
        // The socket response and retry require the original connection to
        // have ended. Do not leave an unused listener running on failure.
        if !task.is_finished() {
            task.abort();
        }
        let actual = task.await;
        if result.is_ok() {
            assert_eq!(Some(actual.unwrap().unwrap()), cut);
        }
    }
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
}

async fn assert_close_effects(owner: &Client, purged: bool, audits: i64) {
    let row = owner
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE mailbox_id = 9345021 AND id = 9345106 AND is_deleted),
                    (SELECT count(*) FROM jmap_changes_journal WHERE mailbox_id = 9345021
                        AND entity_id = 9345106 AND op = 'destroyed'),
                    (SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id = 9345021 AND action = 'imap_close'),
                    EXISTS(SELECT 1 FROM messages WHERE mailbox_id = 9345021 AND id = 9345110 AND is_deleted)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, bool>(0), !purged, "Inbox deleted row");
    assert_eq!(
        row.get::<_, i64>(1),
        i64::from(purged),
        "one destruction per purge"
    );
    assert_eq!(
        row.get::<_, i64>(2),
        audits,
        "successful writable CLOSE only"
    );
    assert!(
        row.get::<_, bool>(3),
        "the deleted Project message must survive"
    );
}

async fn select_inbox(client: &mut peer::Peer) {
    client.send("s SELECT INBOX\r\n").await;
    client
        .expect_all("select", peer::selected("s", false, 6, 1111, 21))
        .await;
}

async fn failed_close(owner: &Client, client: &mut peer::Peer, purged: bool) {
    select_inbox(client).await;
    client.send("c CLOSE\r\n").await;
    client
        .expect("no CLOSED, EXPUNGE or success", "c NO Server error")
        .await;
    assert_close_effects(owner, purged, 0).await;
    client.send("f UID SEARCH DELETED\r\n").await;
    let expected = if purged { "* SEARCH" } else { "* SEARCH 12" };
    client.expect("still selected", expected).await;
    client
        .expect("still selected", "f OK SEARCH completed")
        .await;
}

async fn retry_close(owner: &Client, client: &mut peer::Peer) {
    client.send("r CLOSE\r\n").await;
    client.expect("retry", peer::CLOSED).await;
    client.expect("retry", "r OK CLOSE completed").await;
    client.send("x CLOSE\r\n").await;
    client
        .expect("cleared once", "x NO No mailbox selected")
        .await;
    assert_close_effects(owner, true, 1).await;
}

async fn mark_read_sibling(client: &mut peer::Peer) {
    select_inbox(client).await;
    // UID 3 is read and has a secondary label. It sorts before the seeded
    // deleted UID 12 in the reducer, so an error at 12 tests batch rollback.
    client
        .send("m UID STORE 3 +FLAGS.SILENT (\\Deleted)\r\n")
        .await;
    client.expect("mark sibling", "m OK STORE completed").await;
}

async fn assert_deleted_uids(client: &mut peer::Peer, uids: &str) {
    client.send("f UID SEARCH RETURN (ALL) DELETED\r\n").await;
    client
        .expect(
            "selection",
            &format!("* ESEARCH (TAG \"f\") UID ALL {uids}"),
        )
        .await;
    client.expect("selection", "f OK SEARCH completed").await;
}

#[tokio::test]
async fn close_and_expunge_roll_back_the_batch_on_immediate_or_silent_delete_refusal() {
    exercise("imap-purge-refused", None, async |owner, client| {
        mark_read_sibling(client).await;
        owner.batch_execute(
            "CREATE FUNCTION imap_purge_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               IF OLD.is_flagged THEN RETURN NULL; END IF;
               -- A hold-shaped hint alone is not a BZ015 hold.
               RAISE EXCEPTION 'injected immediate purge refusal'
                 USING HINT = '{\"type\":\"litigation_hold\"}';
             END; $$;
             CREATE TRIGGER imap_purge_refuse BEFORE DELETE ON messages
               FOR EACH ROW WHEN (OLD.mailbox_id = 9345021 AND OLD.id = 9345106)
               EXECUTE FUNCTION imap_purge_refuse()",
        ).await.unwrap();
        let result = AssertUnwindSafe(async {
            for suppress in [false, true] {
                assert_eq!(owner.execute(
                    "UPDATE messages SET is_flagged = $1 WHERE mailbox_id = 9345021 AND id = 9345106",
                    &[&suppress],
                ).await.unwrap(), 1);
                for verb in ["CLOSE", "EXPUNGE"] {
                    client.send(format!("p {verb}\r\n")).await;
                    client.expect("no partial announcement or success", "p NO Server error").await;
                    assert_deleted_uids(client, "3,12").await;
                    assert_close_effects(owner, false, 0).await;
                    let row = owner.query_one(
                        "SELECT mb.jmap_email_state,
                            (SELECT count(*) FROM jmap_changes_journal WHERE mailbox_id = mb.id AND datatype = 'email'),
                            (SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id = mb.id AND action = 'imap_expunge'),
                            (SELECT count(*) FROM orphaned_message_blobs WHERE raw_ref IN ('imap3/1','imap3/6')),
                            (SELECT count(*) FROM imap_membership_uid_ledger l JOIN tags t ON t.id = l.tag_id
                              WHERE t.mailbox_id = mb.id AND l.message_id IN (9345101,9345106) AND l.active),
                            (SELECT count(*) FROM tags WHERE mailbox_id = mb.id AND
                              (name,total_count,unread_count,size_bytes) IN (('Inbox',6,4,8783),('Label',2,1,5296)))
                         FROM mailboxes mb WHERE mb.id = 9345021",
                        &[],
                    ).await.unwrap();
                    let actual: Vec<i64> = (0..6).map(|i| row.get(i)).collect();
                    assert_eq!(actual, [1, 1, 0, 0, 3, 2], "{verb}, suppress={suppress}");
                }
            }
        }).catch_unwind().await;
        owner.batch_execute(
            "DROP TRIGGER imap_purge_refuse ON messages;
             DROP FUNCTION imap_purge_refuse()",
        ).await.unwrap();
        if let Err(error) = result {
            std::panic::resume_unwind(error);
        }
        retry_close(owner, client).await;
    }).await;
}

#[tokio::test]
async fn stale_folder_visibility_blocks_purge_before_any_writes() {
    exercise("imap-purge-stale", None, async |owner, client| {
        select_inbox(client).await;
        let expose =
            "UPDATE tags SET imap_expose = $1 WHERE mailbox_id = 9345021 AND name = 'Inbox'";
        assert_eq!(owner.execute(expose, &[&false]).await.unwrap(), 1);
        for verb in ["EXPUNGE", "CLOSE"] {
            client.send(format!("s {verb}\r\n")).await;
            client.expect("hidden folder", "s NO Server error").await;
            assert_close_effects(owner, false, 0).await;
        }
        assert_eq!(owner.execute(expose, &[&true]).await.unwrap(), 1);
        assert_deleted_uids(client, "12").await;
        retry_close(owner, client).await;
    })
    .await;
}

#[tokio::test]
async fn mixed_hold_expunge_announces_only_the_removed_uid_and_keeps_the_unread_sibling() {
    exercise("imap-purge-mixed", None, async |owner, client| {
        mark_read_sibling(client).await;
        assert_eq!(owner.execute(
            "UPDATE messages SET held = TRUE WHERE mailbox_id = 9345021 AND id = 9345106", &[],
        ).await.unwrap(), 1);
        client.send("q ENABLE QRESYNC\r\n").await;
        client.expect("enable", "* ENABLED QRESYNC CONDSTORE").await;
        client.expect("enable", "q OK ENABLE completed").await;
        client.send("p EXPUNGE\r\n").await;
        client.expect("only UID 3", "* VANISHED 3").await;
        client.expect("committed", "p OK [HIGHESTMODSEQ 3] EXPUNGE completed").await;
        assert_deleted_uids(client, "12").await;
        assert_close_effects(owner, false, 0).await;
        let row = owner.query_one(
            "SELECT (SELECT count(*) FROM tags WHERE mailbox_id = 9345021 AND
                       (name,total_count,unread_count,size_bytes) IN (('Inbox',5,4,7583),('Label',1,1,4096))),
                    (SELECT count(*) FROM jmap_changes_journal WHERE mailbox_id = 9345021
                       AND datatype = 'email' AND entity_id = 9345101 AND state_seq = 2 AND op = 'destroyed'),
                    (SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id = 9345021 AND action = 'imap_expunge'),
                    (SELECT count(*) FROM orphaned_message_blobs WHERE raw_ref = 'imap3/6')",
            &[],
        ).await.unwrap();
        assert_eq!(row.get::<_, i64>(0), 2, "only the read message left the labels");
        assert_eq!(row.get::<_, i64>(1), 1, "purge journal");
        assert_eq!(row.get::<_, i64>(2), 1, "one committed EXPUNGE audit");
        assert_eq!(row.get::<_, i64>(3), 0, "no orphan hint for the held item");
    }).await;
}

#[tokio::test]
async fn close_commit_refusal_preserves_selection_for_retry() {
    exercise("imap-close-refused", None, async |owner, client| {
        owner
            .batch_execute(
                "CREATE FUNCTION imap_close_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'injected CLOSE commit refusal'; END; $$;
             CREATE CONSTRAINT TRIGGER imap_close_refuse AFTER UPDATE ON mailboxes
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
               WHEN (NEW.id = 9345021 AND NEW.jmap_email_state > OLD.jmap_email_state)
               EXECUTE FUNCTION imap_close_refuse()",
            )
            .await
            .unwrap();
        let result = AssertUnwindSafe(failed_close(owner, client, false))
            .catch_unwind()
            .await;
        owner
            .batch_execute(
                "DROP TRIGGER imap_close_refuse ON mailboxes;
                 DROP FUNCTION imap_close_refuse()",
            )
            .await
            .unwrap();
        if let Err(error) = result {
            std::panic::resume_unwind(error);
        }
        retry_close(owner, client).await;
    })
    .await;
}

#[tokio::test]
async fn close_lost_before_commit_preserves_selection_for_retry() {
    exercise(
        "imap-close-unsent",
        Some(CommitCut::BeforeCommit),
        async |owner, client| {
            failed_close(owner, client, false).await;
            retry_close(owner, client).await;
        },
    )
    .await;
}

#[tokio::test]
async fn close_lost_commit_ack_preserves_selection_for_retry() {
    exercise(
        "imap-close-unknown",
        Some(CommitCut::AfterCommit),
        async |owner, client| {
            failed_close(owner, client, true).await;
            retry_close(owner, client).await;
        },
    )
    .await;
}

#[tokio::test]
async fn close_read_only_and_held_messages_survive_without_announcements() {
    exercise("imap-close-held", None, async |owner, client| {
        client.send("e EXAMINE INBOX\r\n").await;
        client
            .expect_all("examine", peer::selected("e", true, 6, 1111, 21))
            .await;
        client.send("r CLOSE\r\n").await;
        client.expect("read only", peer::CLOSED).await;
        client.expect("read only", "r OK CLOSE completed").await;
        assert_close_effects(owner, false, 0).await;
        select_inbox(client).await;
        assert_eq!(
            owner
                .execute(
                    "UPDATE messages SET held = TRUE WHERE mailbox_id = 9345021 AND id = 9345106",
                    &[],
                )
                .await
                .unwrap(),
            1
        );
        client.send("h CLOSE\r\n").await;
        client.expect("held", peer::CLOSED).await;
        client.expect("held", "h OK CLOSE completed").await;
        assert_close_effects(owner, false, 1).await;
    })
    .await;
}

#[tokio::test]
async fn append_indexes_subject_and_preserves_the_original_literal() {
    exercise("imap-append-subject", None, async |_, client| {
        let literal = concat!(
            "From: sender@example.org\r\n",
            "Subject: SJ78-4F28\r\n\t=?UTF-8?Q?caf=C3=A9?=\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n\r\n",
            "Subject: decoy\r\n"
        );
        client.send("s SELECT Dup\r\n").await;
        client
            .expect_all("empty", peer::selected("s", false, 0, 7777, 1))
            .await;
        client
            .send(format!("b APPEND Dup {{{}}}\r\n", literal.len()))
            .await;
        client
            .expect("continuation", "+ Ready for literal data")
            .await;
        client.send(format!("{literal}\r\n")).await;
        client.expect("added", "* 1 EXISTS").await;
        client
            .expect("membership UID", "b OK [APPENDUID 7777 2] APPEND completed")
            .await;

        for (query, expected) in [
            (r#"UID SEARCH SUBJECT "SJ78-4F28""#, "* SEARCH 2"),
            (
                r#"SEARCH CHARSET UTF-8 HEADER Subject "SJ78-4F28 café""#,
                "* SEARCH 1",
            ),
            ("UID SEARCH SUBJECT decoy", "* SEARCH"),
        ] {
            client.send(format!("q {query}\r\n")).await;
            client.expect(query, expected).await;
            client.expect(query, "q OK SEARCH completed").await;
        }
        client.send("f UID FETCH 2 (BODY.PEEK[])\r\n").await;
        client
            .expect(
                "exact MIME",
                &format!(
                    "* 1 FETCH (UID 2 BODY[] {{{}}}\r\n{literal})",
                    literal.len()
                ),
            )
            .await;
        client.expect("exact MIME", "f OK FETCH completed").await;
    })
    .await;
}

#[tokio::test]
async fn append_quoted_destination_is_distinct_from_prefix_and_flags() {
    exercise("imap-append-quoted", None, async |owner, client| {
        const NAME: &str = r#"Project  Team (\Seen) "A" \ Archive {2026} 组"#;
        const WIRE: &str = r#""Project  Team (\\Seen) \"A\" \\ Archive {2026} 组""#;
        // "Project" already exists. Also seed the whitespace-collapsed spelling
        // and another user's exact match, with distinct UIDVALIDITY values.
        owner.execute(
            "INSERT INTO tags (mailbox_id,name,imap_expose,imap_uid_validity,imap_uid_next)
             VALUES (9345021,$1,true,9101,1),(9345021,$2,true,9102,1),(9345022,$1,true,9103,1)",
            &[&NAME, &NAME.replace("  ", " ")],
        ).await.unwrap();
        client.send("s SELECT Project\r\n").await;
        client.expect_all("prefix", peer::selected("s", false, 2, 4444, 3)).await;

        for malformed in [
            r#""Project  bad\q""#,
            r#""Project  unfinished\""#,
            r#""Project  unclosed"#,
            r#""Project"junk"#,
            r#""Project" stray""#,
            r#""Project"(\Seen)"#,
            r#""""#,
        ] {
            client.send(format!("b APPEND {malformed} {{4}}\r\n")).await;
            client.expect("no continuation", "b BAD Invalid mailbox name").await;
        }
        for malformed in [
            r#""Project" (\Seen"#,
            r#""Project" ((\Flagged))"#,
            r#""Project" (\Seen) (\Draft)"#,
            r#""Project" (\Seen))"#,
            r#""Project" ("Inbox")"#,
        ] {
            client.send(format!("f APPEND {malformed} {{4}}\r\n")).await;
            client.expect("no continuation", "f BAD Invalid flag list").await;
        }
        for malformed in [
            r#""Project" "Inbox""#,
            r#""Project" (\Seen) "Inbox""#,
            r#""Project" "29-Feb-2025 10:20:30 +0000""#,
            r#""Project" "04-Mar-2025 10:20:30 +0000" junk"#,
            r#""Project" "04-Mar-2025 10:20:30 +0000" "Inbox""#,
        ] {
            client.send(format!("d APPEND {malformed} {{4}}\r\n")).await;
            client.expect("no continuation", "d BAD Invalid APPEND arguments").await;
        }
        client.send(format!("l APPEND {WIRE} {{50000001}}\r\n")).await;
        client.expect("bounded literal", "l BAD Invalid literal size").await;
        client.send("n NOOP\r\n").await;
        client.expect("still synchronized", "n OK NOOP completed").await;
        let rejected = owner.query_one(
            "SELECT t.total_count, t.imap_uid_next,
                    (SELECT count(*) FROM messages WHERE mailbox_id IN (9345021,9345022)
                     AND raw_ref LIKE 'append-%')
             FROM tags t WHERE t.mailbox_id = 9345021 AND t.name = 'Project'",
            &[],
        ).await.unwrap();
        assert_eq!(rejected.get::<_, i32>(0), 2, "prefix contents");
        assert_eq!(rejected.get::<_, i64>(1), 3, "prefix UID allocation");
        assert_eq!(rejected.get::<_, i64>(2), 0, "no rejected literal was written");

        for (tag, flags, body, uid) in [
            ("p", r"(\Flagged \Answered \Draft)", "data", 2),
            ("q", "", "text", 4),
        ] {
            client.send(format!(
                "{tag} APPEND {WIRE}  {flags} \"04-Mar-2025 10:20:30 +0000\" {{4}}\r\n"
            )).await;
            client.expect("continuation", "+ Ready for literal data").await;
            client.send(format!("{body}\r\n")).await;
            client.expect("no EXISTS for the selected decoy",
                &format!("{tag} OK [APPENDUID 9101 {uid}] APPEND completed")).await;
        }
        let rows = owner.query(
            "SELECT m.mailbox_id,t.name,m.body_text,m.is_read,m.is_flagged,m.is_answered,m.is_draft
               FROM messages m JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at
               JOIN tags t ON t.id = mt.tag_id AND t.mailbox_id = m.mailbox_id
              WHERE m.mailbox_id IN (9345021,9345022) AND m.raw_ref LIKE 'append-%' AND mt.is_primary
              ORDER BY m.body_text", &[],
        ).await.unwrap();
        assert_eq!(rows.len(), 2);
        for (row, (body, flags)) in rows.iter().zip([("data", true), ("text", false)]) {
            assert_eq!(row.get::<_, i64>(0), 9345021);
            assert_eq!(row.get::<_, &str>(1), NAME);
            assert_eq!(row.get::<_, &str>(2), body);
            assert!(!row.get::<_, bool>(3), "mailbox text is not a Seen flag");
            for idx in 4..=6 {
                assert_eq!(row.get::<_, bool>(idx), flags);
            }
        }
    }).await;
}
