//! Independent socket and committed-state checks for CLOSE, APPEND, SEARCH and FETCH.
use super::start;
use crate::common::{peer, serial, server};
use futures_util::FutureExt;
use setjoin_conformance::harness::Db;
use std::panic::AssertUnwindSafe;
use std::time::SystemTime;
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
    exercise_transport(case, cut, "plain", check).await;
}

async fn exercise_transport(
    case: &str,
    cut: Option<CommitCut>,
    transport: &str,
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
        // The first read-write transaction through the proxy must be the action under test.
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
    let running = start(server(&db, transport)).await;
    let result = AssertUnwindSafe(async {
        let mut client = peer::Peer::connect(running.addr, transport).await;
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
async fn create_requires_one_complete_mailbox_and_decodes_escapes() {
    exercise("imap-create-name", None, async |_, client| {
        for name in [r#""Open"#, r#""Folder" extra"#, r#""Bad\q""#, "One Two"] {
            client.send(format!("c CREATE {name}\r\n")).await;
            client.expect(name, "c BAD Invalid mailbox name").await;
        }
        let name = r#""Team  \"A\"\\Notes""#;
        client.send(format!("c CREATE {name}\r\n")).await;
        client.expect("create", "c OK CREATE completed").await;
        client.send(format!("d DELETE {name}\r\n")).await;
        client.expect("same name", "d OK DELETE completed").await;
    })
    .await;
}

#[tokio::test]
async fn hierarchy_requires_quotes_around_mailbox_names_with_spaces() {
    exercise("imap-mailbox-atom", None, async |_, client| {
        client.send("c CREATE \"Inbox extra\"\r\n").await;
        client.expect("create", "c OK CREATE completed").await;
        client.send("q STATUS \"Inbox extra\" (MESSAGES)\r\n").await;
        client
            .expect("quoted name", "* STATUS \"Inbox extra\" (MESSAGES 0)")
            .await;
        client.expect("status", "q OK STATUS completed").await;
        for name in ["Inbox extra", "Inbox\t", "A*", "A%", "A{1}", "A()"] {
            client.send(format!("t STATUS {name} (MESSAGES)\r\n")).await;
            client.expect(name, "t BAD Invalid mailbox name").await;
        }
        for verb in ["SELECT", "EXAMINE"] {
            select_inbox(client).await;
            client.send(format!("x {verb} Inbox extra\r\n")).await;
            client.expect("deselect", peer::CLOSED).await;
            client.expect(verb, "x NO No such mailbox").await;
            client.send("f FETCH 1 FLAGS\r\n").await;
            client
                .expect("unselected", "f NO No mailbox selected")
                .await;
        }
    })
    .await;
}

#[tokio::test]
async fn delete_clears_the_selected_alias_only_after_a_valid_mutation() {
    exercise("imap-delete-alias", None, async |_, client| {
        client.send("s SELECT Work\r\n").await;
        client
            .expect_all("alias", peer::selected("s", false, 0, 8888, 1))
            .await;
        client.send("r RENAME Reports Other Folder\r\n").await;
        client
            .expect("extra name", "r BAD Invalid mailbox names")
            .await;
        client.send("d DELETE \"Reports\r\n").await;
        client
            .expect("open quote", "d BAD Invalid mailbox name")
            .await;
        client.send("d DELETE Reports\r\n").await;
        client.expect("selected tag", peer::CLOSED).await;
        client.expect("delete", "d OK DELETE completed").await;
        client.send("f UID FETCH 1 FLAGS\r\n").await;
        client
            .expect("unselected", "f NO No mailbox selected")
            .await;
    })
    .await;
}

#[tokio::test]
async fn close_and_expunge_reject_arguments_without_losing_marks() {
    exercise("imap-purge-args", None, async |owner, client| {
        mark_read_sibling(client).await;
        client.send("s SELECT INBOX\r\n").await;
        client.expect("reselect", peer::CLOSED).await;
        client
            .expect_all("retained", peer::selected("s", false, 6, 1111, 21))
            .await;
        assert_deleted_uids(client, "3,12").await;

        // RFC 3501 §§6.4.2 and 6.4.3 give CLOSE and EXPUNGE no arguments.
        for command in ["cLoSe Project", "EXPUNGE 3"] {
            client.send(format!("p {command}\r\n")).await;
            client.expect(command, "p BAD Invalid arguments").await;
            assert_deleted_uids(client, "3,12").await;
            assert_close_effects(owner, false, 0).await;
        }

        let expunge_audits = owner
            .query(
                "SELECT 1 FROM mailbox_audit_log
                 WHERE mailbox_id = 9345021 AND action = 'imap_expunge'",
                &[],
            )
            .await
            .unwrap();
        assert!(expunge_audits.is_empty());

        client.send("u STORE 1 -FLAGS (\\Deleted)\r\n").await;
        client
            .expect("restored", "* 1 FETCH (UID 3 FLAGS (\\Seen))")
            .await;
        client.expect("restored", "u OK STORE completed").await;
        assert_deleted_uids(client, "12").await;
        client.send("r CLOSE  \r\n").await;
        client.expect("retry", peer::CLOSED).await;
        client.expect("retry", "r OK CLOSE completed").await;
        assert_close_effects(owner, true, 1).await;

        client.send("s SELECT INBOX\r\n").await;
        client
            .expect_all("reopen", peer::selected("s", false, 5, 1111, 21))
            .await;
        client.send("v UID SEARCH ALL\r\n").await;
        client.expect("survivors", "* SEARCH 3 5 11 14 20").await;
        client.expect("survivors", "v OK SEARCH completed").await;
    })
    .await;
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
async fn search_header_presence_survives_nested_utf8_filters() {
    exercise("imap-search-header", None, async |owner, client| {
        // UID 3 lacks a Subject, UID 5 has an empty one. UID 12 is deleted.
        // UIDs 14 and 20 distinguish literal % and _ from SQL wildcards.
        for (id, subject) in [
            (9345101_i64, None),
            (9345102, Some("")),
            (9345105, Some("计划 (A) 50%_组")),
            (9345106, Some("计划 (A) 50%_组")),
            (9345107, Some("计划 (A) 500_组")),
            (9345108, Some("计划 (A) 50%X组")),
        ] {
            let parent = (id == 9345102).then_some("<mid-3@imap3.test>");
            let references = (id == 9345105).then_some("<mid-5@imap3.test>");
            let reply_to = (id == 9345107).then_some("reply@imap3.test");
            let changed = owner
                .execute(
                    "UPDATE messages SET subject = $2, in_reply_to = $3,
                            references_hdr = $4, reply_to = $5
                      WHERE mailbox_id = 9345021 AND id = $1",
                    &[&id, &subject, &parent, &references, &reply_to],
                )
                .await
                .unwrap();
            assert_eq!(changed, 1);
        }
        select_inbox(client).await;
        for (query, expected) in [
            (r#"SEARCH HEADER Subject """#, "* SEARCH 2 3 4 5 6"),
            (r#"UID SEARCH NOT HEADER Subject """#, "* SEARCH 3"),
            (
                concat!(
                    "UID SEARCH RETURN (ALL COUNT) CHARSET UTF-8 OR ",
                    r#"(HEADER "sUbJeCt" "计划 (A) 50%_组" UNDELETED) NOT HEADER Subject """#
                ),
                r#"* ESEARCH (TAG "q") UID ALL 3,11 COUNT 2"#,
            ),
            (
                r#"SEARCH CHARSET UTF-8 NOT (OR HEADER Subject "50%" HEADER Subject "500_组")"#,
                "* SEARCH 1 2",
            ),
            (r#"SEARCH HEADER In-Reply-To """#, "* SEARCH 2"),
            (r#"SEARCH HEADER References """#, "* SEARCH 3"),
            (r#"SEARCH HEADER Reply-To """#, "* SEARCH 5"),
            (
                "UID SEARCH OR HEADER In-Reply-To mid-3 \
                 OR HEADER References mid-5 HEADER Reply-To reply",
                "* SEARCH 5 11 14",
            ),
            (
                "SEARCH OR HEADER In-Reply-To mid-5 \
                 OR HEADER References mid-3 HEADER Reply-To other",
                "* SEARCH",
            ),
        ] {
            client.send(format!("q {query}\r\n")).await;
            client.expect(query, expected).await;
            client.expect(query, "q OK SEARCH completed").await;
        }
    })
    .await;
}

// RFC 3501 §6.4.4 treats an empty HEADER needle as presence. All three
// projections stay NULL on APPEND, including after reselect at full quota.
#[tokio::test]
async fn search_reply_headers_uses_the_appended_outer_fields() {
    exercise("imap-search-append", None, async |owner, client| {
        let literals = [
            concat!(
                "From: sender@example.org\r\nSubject: 计划 (A)\r\n",
                "Reply-To: reply@example.org\r\nIn-Reply-To: <parent@example.org>\r\n",
                "References: <root@example.org>\r\n\t<parent@example.org>\r\n\r\nTest"
            ),
            concat!(
                "Subject: 计划 (A)\r\nContent-Type: message/rfc822\r\n\r\n",
                "From: nested@example.org\r\nReply-To: nested@example.org\r\n",
                "In-Reply-To: <nested@example.org>\r\nReferences: <nested@example.org>\r\n\r\n",
                "Reply-To: body@example.org"
            ),
            "Reply-To:\r\nIn-Reply-To: \t\r\nReferences:\r\n\r\nempty",
            concat!(
                "Reply-To: first@example.org\r\n",
                "rEpLy-To: =?UTF-8?Q?caf=C3=A9?=\r\n\t=?UTF-8?B?5Lit?= ",
                "50%_\\组 <last@example.org>\r\n\r\nduplicate"
            ),
        ];
        client.send("s SELECT Dup\r\n").await;
        client
            .expect_all("empty", peer::selected("s", false, 0, 7777, 1))
            .await;
        for (i, literal) in literals.iter().enumerate() {
            let seq = i + 1;
            let uid = 2 * seq;
            send_literal(client, "Dup", literal).await;
            client.expect("count", &format!("* {seq} EXISTS")).await;
            client
                .expect(
                    "membership UID",
                    &format!("a OK [APPENDUID 7777 {uid}] APPEND completed"),
                )
                .await;
            client
                .send(format!("f UID FETCH {uid} BODY.PEEK[]\r\n"))
                .await;
            client
                .expect(
                    "exact MIME",
                    &format!(
                        "* {seq} FETCH (UID {uid} BODY[] {{{}}}\r\n{literal})",
                        literal.len()
                    ),
                )
                .await;
            client.expect("peek", "f OK FETCH completed").await;
        }

        let size = literals.iter().map(|s| s.len() as i64).sum::<i64>();
        let changed = owner
            .execute(
                "UPDATE mailboxes SET quota_bytes=used_bytes WHERE id=9345021 AND user_id=9345011
                   AND used_bytes=$1 AND jmap_email_state=4",
                &[&size],
            )
            .await
            .unwrap();
        assert_eq!(changed, 1);
        client.send("r EXAMINE Dup\r\n").await;
        client.expect("reselect", peer::CLOSED).await;
        client
            .expect_all("reselect", peer::selected("r", true, 4, 7777, 9))
            .await;
        for (query, expected) in [
            (r#"UID SEARCH HEADER Reply-To """#, "* SEARCH 2 6 8"),
            (r#"UID SEARCH NOT HEADER Reply-To """#, "* SEARCH 4"),
            (r#"UID SEARCH HEADER In-Reply-To """#, "* SEARCH 2 6"),
            (r#"UID SEARCH NOT HEADER In-Reply-To """#, "* SEARCH 4 8"),
            (r#"UID SEARCH HEADER References """#, "* SEARCH 2 6"),
            (r#"UID SEARCH NOT HEADER References """#, "* SEARCH 4 8"),
            ("SEARCH HEADER In-Reply-To PARENT", "* SEARCH 1"),
            (r#"SEARCH HEADER References "org> <parent""#, "* SEARCH 1"),
            ("SEARCH HEADER Reply-To FIRST", "* SEARCH 4"),
            ("SEARCH HEADER Reply-To nested", "* SEARCH"),
            ("SEARCH HEADER Reply-To body", "* SEARCH"),
            ("SEARCH HEADER Reply-To 50%X", "* SEARCH"),
            (r#"SEARCH HEADER Reply-To "5_%""#, "* SEARCH"),
            (
                r#"UID SEARCH CHARSET UTF-8 HEADER Reply-To "CAFÉ中 50%_\\组""#,
                "* SEARCH 8",
            ),
            (
                concat!(
                    "UID SEARCH RETURN (ALL MIN MAX COUNT) CHARSET UTF-8 OR ",
                    r#"(SUBJECT "计划 (A)" NOT HEADER In-Reply-To "") "#,
                    r#"(HEADER "Reply-To" "50%_" UNSEEN)"#
                ),
                r#"* ESEARCH (TAG "q") UID MIN 4 MAX 8 ALL 4,8 COUNT 2"#,
            ),
        ] {
            client.send(format!("q {query}\r\n")).await;
            client.expect(query, expected).await;
            client.expect(query, "q OK SEARCH completed").await;
        }

        // RFC 7162 §3.1.5. UID 2 matched, later UIDs have higher MODSEQs.
        client
            .send("m UID SEARCH MODSEQ 1 HEADER Reply-To reply@example.org\r\n")
            .await;
        client
            .expect("activate", "* OK [HIGHESTMODSEQ 5] Highest")
            .await;
        client
            .expect("matched MODSEQ", "* SEARCH 2 (MODSEQ 2)")
            .await;
        client.expect("done", "m OK SEARCH completed").await;
        let count: i64 = owner
            .query_one(
                "SELECT count(*) FROM messages m JOIN mailboxes b ON m.mailbox_id=b.id
                  WHERE b.id=9345021 AND b.user_id=9345011 AND b.used_bytes=$1
                    AND b.quota_bytes=b.used_bytes AND b.jmap_email_state=4
                    AND m.folder_id=get_tag_id('Dup',b.id) AND NOT m.is_read
                    AND m.in_reply_to IS NULL AND m.reply_to IS NULL AND m.references_hdr IS NULL",
                &[&size],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(count, 4);
    })
    .await;
}

#[tokio::test]
async fn search_reply_headers_rejects_incomplete_large_blocks_without_partial_results() {
    exercise("imap-search-edge", None, async |_, client| {
        let prefix = "Reply-To: exact@example.org\r\nX: ";
        let block = |len: usize| {
            let padding = "x".repeat(len - prefix.len() - 4);
            format!("{prefix}{padding}\r\n\r\nbody")
        };
        for (uid, literal) in [
            (2, block(65536)),
            (4, block(65537)),
            (6, "Reply-To: bare text".into()),
        ] {
            send_literal(client, "Dup", &literal).await;
            client
                .expect(
                    "UID",
                    &format!("a OK [APPENDUID 7777 {uid}] APPEND completed"),
                )
                .await;
        }
        client.send("s SELECT Dup\r\n").await;
        client
            .expect_all("selected", peer::selected("s", false, 3, 7777, 7))
            .await;
        client.send("n UID SEARCH HEADER Reply-To exact\r\n").await;
        client.expect("too large", "n NO Server error").await;
        client
            .send("y UID SEARCH UID 2,6 HEADER Reply-To \"\"\r\n")
            .await;
        client.expect("exact only", "* SEARCH 2").await;
        client.expect("retry", "y OK SEARCH completed").await;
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
        client.send("m APPEND Project {4} \r\n").await;
        client.expect("no continuation", "m BAD Expected literal size").await;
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

async fn label_projection(legacy: bool) {
    let case = if legacy {
        "imap-label-legacy"
    } else {
        "imap-label-membership"
    };
    exercise(case, None, async |owner, client| {
        // Label starts with two secondary links (one unread) and UIDNEXT 3.
        // Publish only it, its aliased parent, and Inbox. The real Orphan
        // child is unsubscribed and must not affect LIST flags.
        owner.batch_execute(r#"
            UPDATE tags SET imap_name = 'A "desk" \ Root'
             WHERE mailbox_id = 9345021 AND name = 'Reports';
            UPDATE tags SET parent_id = get_tag_id('Reports', 9345021),
                            imap_name = 'Team  (QRESYNC)'
             WHERE mailbox_id = 9345021 AND name = 'Label';
            INSERT INTO user_imap_settings(user_id, folder_separator, exposed_tag_ids)
            VALUES (9345011, '.', ARRAY(SELECT id FROM tags WHERE mailbox_id = 9345021
                                       AND name IN ('Inbox','Reports','Label')))"#).await.unwrap();
        if legacy {
            owner.execute(
                "INSERT INTO imap_membership_uid_ledger(tag_id, imap_uid, message_id, received_at, active)
                 SELECT id, 40, 9345199, now(), true FROM tags WHERE mailbox_id = 9345021 AND name = 'Label'",
                &[],
            ).await.unwrap();
        }
        const PATH: &str = r#""A \"desk\" \\ Root.Team  (QRESYNC)""#;
        let (uid, allocated) = if legacy { (3, 41) } else { (4, 4) };
        let next = allocated + 1;
        client.send("l LIST \"\" \"*\"\r\n").await;
        client.expect_list("subscribed hierarchy", vec![
            r#"* LIST (\HasNoChildren \Inbox) "." "Inbox""#.into(),
            r#"* LIST (\HasChildren) "." "A \"desk\" \\ Root""#.into(),
            format!(r#"* LIST (\HasNoChildren) "." {PATH}"#),
            "l OK LIST completed".into(),
        ]).await;
        client.send(format!("b STATUS {PATH} (UIDVALIDITY MESSAGES UNSEEN UIDNEXT)\r\n")).await;
        client.expect("no accessible row", &format!(
            "* STATUS {PATH} (UIDVALIDITY 5555 MESSAGES 0 UNSEEN 0 UIDNEXT 3)"
        )).await;
        client.expect("status", "b OK STATUS completed").await;
        client.send("s SELECT Label\r\n").await;
        client.expect_all("canonical leaf", peer::selected("s", false, 0, 5555, 3)).await;
        client.send("h UID SEARCH ALL\r\n").await;
        client.expect("no secondary hits", "* SEARCH").await;
        client.expect("search", "h OK SEARCH completed").await;

        client.send(format!("a APPEND {PATH} {{4}}\r\n")).await;
        client.expect("literal", "+ Ready for literal data").await;
        client.send("data\r\n").await;
        client.expect("primary only", "* 1 EXISTS").await;
        client.expect("effective UID", &format!("a OK [APPENDUID 5555 {uid}] APPEND completed")).await;
        client.send(format!("m UID STORE {uid} +FLAGS.SILENT (\\Deleted)\r\n")).await;
        client.expect("retained mark", "m OK STORE completed").await;
        client.send("f FETCH 1:* (UID FLAGS)\r\n").await;
        client.expect("one addressable row", &format!("* 1 FETCH (UID {uid} FLAGS (\\Deleted))")).await;
        client.expect("fetch", "f OK FETCH completed").await;
        client.send("d UID SEARCH DELETED\r\n").await;
        client.expect("mark searchable", &format!("* SEARCH {uid}")).await;
        client.expect("search", "d OK SEARCH completed").await;
        client.send("u STATUS \"Team  (QRESYNC)\" (MESSAGES UNSEEN)\r\n").await;
        client.expect("alias leaf", "* STATUS \"Team  (QRESYNC)\" (MESSAGES 1 UNSEEN 1)").await;
        client.expect("status", "u OK STATUS completed").await;
        client.send(format!("r EXAMINE {PATH}\r\n")).await;
        client.expect("switch", peer::CLOSED).await;
        client.expect_all("readonly", peer::selected("r", true, 1, 5555, next)).await;
        client.send("e ENABLE QRESYNC\r\n").await;
        client.expect("enable", "* ENABLED QRESYNC CONDSTORE").await;
        client.expect("enable", "e OK ENABLE completed").await;
        for (validity, delta) in [(5555, true), (5556, false)] {
            client.send(format!("q SELECT {PATH} (QRESYNC ({validity} 1 {uid}))\r\n")).await;
            client.expect("switch", peer::CLOSED).await;
            let mut expected = peer::selected("q", false, 1, 5555, next);
            let completion = expected.pop().unwrap();
            expected.push("* OK [HIGHESTMODSEQ 3] Highest".into());
            if delta {
                expected.push(format!("* 1 FETCH (UID {uid} FLAGS (\\Deleted) MODSEQ (3))"));
            }
            expected.push(completion);
            client.expect_all("resync uses negotiated UID mode", expected).await;
        }
        let state = owner.query_one(
            "SELECT t.total_count, t.unread_count, t.imap_uid_next, m.imap_uid, mt.imap_uid,
                    m.is_deleted AND m.deleted_at IS NULL,
                    (SELECT count(*) FROM message_tags other WHERE other.tag_id = t.id AND NOT other.is_primary)
             FROM tags t JOIN message_tags mt ON mt.tag_id=t.id AND mt.is_primary
             JOIN messages m ON (m.id,m.received_at) = (mt.message_id,mt.received_at) AND m.mailbox_id=t.mailbox_id
             WHERE t.mailbox_id=9345021 AND t.name='Label'", &[],
        ).await.unwrap();
        assert_eq!((state.get::<_, i32>(0), state.get::<_, i32>(1)), (3, 2));
        assert_eq!(state.get::<_, i64>(2), next);
        assert_eq!(state.get::<_, i64>(3), 3);
        assert_eq!(state.get::<_, i64>(4), allocated);
        assert!(state.get::<_, bool>(5));
        assert_eq!(state.get::<_, i64>(6), 2);
    }).await;
}

#[tokio::test]
async fn hierarchy_counts_only_primary_memberships_in_membership_uid_mode() {
    label_projection(false).await;
}

#[tokio::test]
async fn hierarchy_counts_only_primary_memberships_in_message_uid_mode() {
    label_projection(true).await;
}

#[tokio::test]
async fn hierarchy_list_delimiter_reloads_settings_and_rejects_invalid_values() {
    exercise("imap-list-delimiter", None, async |owner, client| {
        // RFC 5258 §3. A basic empty-name LIST returns only the namespace root.
        const DEFAULT_ROOT: &str = r#"* LIST (\Noselect) "/" """#;
        client.send("d LIST \"\" \"\"\r\n").await;
        client.expect("missing settings", DEFAULT_ROOT).await;
        client.expect("only the root", "d OK LIST completed").await;

        owner
            .batch_execute(
                "INSERT INTO user_imap_settings(user_id,expose_all) VALUES (9345011,true)",
            )
            .await
            .unwrap();
        let update = "UPDATE user_imap_settings SET folder_separator=$1 WHERE user_id=9345011";
        for (separator, responses) in [
            ("::", None),
            ("\r", None),
            (
                "\"",
                Some((
                    r#"* LIST (\Noselect) "\"" """#,
                    r#"* NAMESPACE (("" "\"")) NIL NIL"#,
                )),
            ),
            (
                "",
                Some((DEFAULT_ROOT, r#"* NAMESPACE (("" "/")) NIL NIL"#)),
            ),
        ] {
            assert_eq!(owner.execute(update, &[&separator]).await.unwrap(), 1);
            client.send("r LIST \"\"   \"\"\r\nn NAMESPACE\r\n").await;
            if let Some((root, namespace)) = responses {
                client.expect("updated delimiter", root).await;
                client.expect("only the root", "r OK LIST completed").await;
                client.expect("same delimiter", namespace).await;
                client.expect("namespace", "n OK NAMESPACE completed").await;
            } else {
                client.expect("no partial LIST", "r NO Server error").await;
                client.expect("no namespace", "n NO Server error").await;
                client.send("l LIST \"\" \"*\"\r\n").await;
                client.expect("no folders", "l NO Server error").await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn hierarchy_secondary_list_escapes_delimiter_and_counts_only_published_children() {
    exercise("imap-secondary-list", None, async |owner, client| {
        // IMAP DOX, Selection, visibility and synchronization. The leaf sorts
        // first and is subscribed even when its intermediate parent is not.
        owner
            .batch_execute(
                r#"
                INSERT INTO mailboxes(id,user_id,domain_id,email,display_name,type,is_primary)
                VALUES (9345025,9345011,9345001,'branch@imap3.test','Branch','personal',false);
                INSERT INTO tags(mailbox_id,name,imap_name,sort_order)
                VALUES (9345025,'Branch','Branch "East"',30);
                INSERT INTO tags(mailbox_id,parent_id,name,imap_name,sort_order)
                VALUES (9345025,get_tag_id('Branch',9345025),'Quarter','2026/Q4',20);
                INSERT INTO tags(mailbox_id,parent_id,name,imap_name,sort_order,imap_uid_validity)
                VALUES (9345025,get_tag_id('Quarter',9345025),'Review','Team  résumé',10,8181);
                INSERT INTO user_imap_settings(user_id,folder_separator,exposed_tag_ids)
                VALUES (9345011,chr(92),ARRAY[get_tag_id('Branch',9345025),
                                               get_tag_id('Review',9345025)])"#,
            )
            .await
            .unwrap();

        const PATH: &str = r#""Branch \"East\"\\2026/Q4\\Team  résumé""#;
        client.send("m LIST \"\" \"*\"\r\n").await;
        client
            .expect(
                "no published children",
                r#"* LIST (\HasNoChildren) "\\" "Branch \"East\"""#,
            )
            .await;
        client.expect("no orphan", "m OK LIST completed").await;

        owner
            .batch_execute(
                "UPDATE user_imap_settings
                    SET exposed_tag_ids = array_append(exposed_tag_ids,get_tag_id('Quarter',9345025))
                  WHERE user_id = 9345011",
            )
            .await
            .unwrap();
        client.send("l LIST \"\" \"*\"\r\n").await;
        client
            .expect_list(
                "complete secondary hierarchy",
                vec![
                    r#"* LIST (\HasChildren) "\\" "Branch \"East\"""#.into(),
                    r#"* LIST (\HasChildren) "\\" "Branch \"East\"\\2026/Q4""#.into(),
                    format!(r#"* LIST (\HasNoChildren) "\\" {PATH}"#),
                    "l OK LIST completed".into(),
                ],
            )
            .await;
        client
            .send(format!("s STATUS {PATH} (UIDVALIDITY MESSAGES)\r\n"))
            .await;
        client
            .expect(
                "escaped path round trip",
                &format!("* STATUS {PATH} (UIDVALIDITY 8181 MESSAGES 0)"),
            )
            .await;
        client.expect("status", "s OK STATUS completed").await;
        client.send(format!("x EXAMINE {PATH}\r\n")).await;
        client
            .expect_all("secondary leaf", peer::selected("x", true, 0, 8181, 1))
            .await;

        owner
            .batch_execute(
                "UPDATE user_imap_settings SET exposed_tag_ids = '{}' WHERE user_id = 9345011",
            )
            .await
            .unwrap();
        client.send("e LIST \"\" \"*\"\r\n").await;
        client
            .expect("empty inventory", "e OK LIST completed")
            .await;
        client.send("d LIST \"\" \"\"\r\n").await;
        client
            .expect("delimiter still available", r#"* LIST (\Noselect) "\\" """#)
            .await;
        client.expect("only the root", "d OK LIST completed").await;
    })
    .await;
}

#[tokio::test]
async fn hierarchy_refuses_unpublished_ancestors_without_partial_results() {
    exercise("imap-unpublished-chain", None, async |owner, client| {
        select_inbox(client).await;
        owner.batch_execute(
            "UPDATE tags SET imap_expose = false WHERE mailbox_id = 9345021 AND tag_type = 'system' AND name <> 'Inbox';
             UPDATE tags SET parent_id = get_tag_id('Dup',9345021) WHERE mailbox_id = 9345021 AND name = 'Empty';
             UPDATE tags SET parent_id = get_tag_id('Empty',9345021) WHERE mailbox_id = 9345021 AND name = 'Dup';
             UPDATE tags SET parent_id = get_tag_id('Inbox',9345022) WHERE mailbox_id = 9345021 AND name = 'Label';
             UPDATE tags SET parent_id = get_tag_id('Reports',9345021) WHERE mailbox_id = 9345021 AND name = 'Orphan';
             INSERT INTO tags(mailbox_id, name, imap_name) VALUES
                (9345021,'OtherAlias','Work'), (9345021,'Control','bad' || chr(13) || chr(10) || 'frame');
             INSERT INTO user_imap_settings(user_id, exposed_tag_ids)
             VALUES (9345011, ARRAY(SELECT id FROM tags WHERE mailbox_id=9345021 AND name <> 'Project'))"
        ).await.unwrap();
        client.send("l LIST \"\" \"*\"\r\n").await;
        client.expect("only reachable root", r#"* LIST (\HasNoChildren \Inbox) "/" "Inbox""#).await;
        client.expect("no partial paths", "l OK LIST completed").await;
        for name in ["Hidden", "Sub", "Project/Sub", "Dup", "Empty", "Label", "Work", "Orphan", "Work/Orphan", "Control"] {
            client.send(format!("t STATUS {name} (MESSAGES UIDVALIDITY)\r\n")).await;
            client.expect(name, "t NO No such mailbox").await;
        }
        for verb in ["UID COPY", "UID MOVE"] {
            for name in ["Hidden", "Sub", "Project/Sub", "Work", "Label", "Empty", "Orphan"] {
                client.send(format!("x {verb} 3 {name}\r\n")).await;
                let reason = if verb == "UID COPY" { "x NO COPY failed" } else { "x NO MOVE failed" };
                client.expect(name, reason).await;
            }
        }
        for name in ["Project/Sub", "Work", "Hidden", "Empty", "Label"] {
            client.send(format!("a APPEND {name} {{4}}\r\n")).await;
            client.expect("well-formed command", "+ Ready for literal data").await;
            client.send("body\r\n").await;
            client.expect(name, "a NO No such mailbox").await;
        }
        client.send("u UID SEARCH ALL\r\n").await;
        client.expect("source intact", "* SEARCH 3 5 11 12 14 20").await;
        client.expect("search", "u OK SEARCH completed").await;
        client.send("e ENABLE QRESYNC\r\n").await;
        client.expect("enable", "* ENABLED QRESYNC CONDSTORE").await;
        client.expect("enable", "e OK ENABLE completed").await;
        client.send("q SELECT Project/Sub (QRESYNC (3333 1))\r\n").await;
        client.expect("switch", peer::CLOSED).await;
        client.expect("no partial snapshot", "q NO No such mailbox").await;
        for name in ["Sub", "Label", "Empty", "Work/Orphan", "Work", "Control"] {
            client.send(format!("s EXAMINE {name}\r\n")).await;
            client.expect(name, "s NO No such mailbox").await;
        }
        client.send("f UID FETCH 1:* (UID)\r\n").await;
        client.expect("failed selection clears state", "f NO No mailbox selected").await;
        let intact: bool = owner.query_one(
            "SELECT mb.used_bytes = 0 AND mb.jmap_email_state = 0 AND mb.jmap_tag_state = 0
               AND (SELECT count(*) FROM messages WHERE mailbox_id=mb.id) = 8
               AND NOT EXISTS (SELECT FROM mailbox_audit_log WHERE mailbox_id=mb.id)
               AND NOT EXISTS (SELECT FROM jmap_changes_journal WHERE mailbox_id=mb.id AND datatype='email')
               AND (SELECT count(*) FROM messages WHERE mailbox_id = 9345022) = 1
             FROM mailboxes mb WHERE mb.id = 9345021", &[],
        ).await.unwrap().get(0);
        assert!(intact);
    }).await;
}

#[tokio::test]
async fn hierarchy_append_rejects_a_replaced_path_and_an_unterminated_literal() {
    exercise("imap-append-path-wait", None, async |owner, client| {
        client.send("s SELECT Project/Sub\r\n").await;
        client.expect_all("original path", peer::selected("s", false, 0, 3333, 1)).await;
        client.send("a APPEND Project/Sub {4}\r\n").await;
        client.expect("literal", "+ Ready for literal data").await;
        // Neither the old tag's new path nor the replacement which acquired
        // the original address is the command's verified destination.
        owner.batch_execute(
            "UPDATE tags SET name='Changed' WHERE mailbox_id=9345021 AND name='Project';
             UPDATE tags SET name='Project' WHERE mailbox_id=9345021 AND name='Dup';
             UPDATE tags SET parent_id=get_tag_id('Project',9345021), imap_name='Sub'
              WHERE mailbox_id=9345021 AND name='Empty'"
        ).await.unwrap();
        client.send("data\r\n").await;
        client.expect("no redirection", "a NO APPEND failed").await;
        client.send("b APPEND Changed/Sub {4}\r\n").await;
        client.expect("retry prompt", "+ Ready for literal data").await;
        client.send("data trailing\r\n").await;
        client.expect("no trailing command", "b BAD Invalid APPEND arguments").await;
        client.send("t STATUS Changed/Sub (UIDVALIDITY UIDNEXT MESSAGES)\r\n").await;
        client.expect("unchanged", "* STATUS \"Changed/Sub\" (UIDVALIDITY 3333 UIDNEXT 1 MESSAGES 0)").await;
        client.expect("status", "t OK STATUS completed").await;
        client.send("r APPEND Changed/Sub {4}\r\n").await;
        client.expect("retry prompt", "+ Ready for literal data").await;
        client.send("live\r\n").await;
        client.expect("selected ID survived rename", "* 1 EXISTS").await;
        client.expect("first UID", "r OK [APPENDUID 3333 2] APPEND completed").await;
        client.send("c APPEND Changed/Sub {4}\r\n").await;
        client.expect("cancel prompt", "+ Ready for literal data").await;
        client.send("lost").await;
        client.shutdown().await;
        client.expect("missing literal terminator", "c NO Failed to read message data").await;
        client.eof("cancelled").await;
        let row = owner.query_one(
            "SELECT mb.used_bytes, mb.jmap_email_state, mb.jmap_tag_state,
                    (SELECT count(*) FROM jmap_changes_journal j WHERE j.mailbox_id=mb.id AND j.datatype='email'),
                    (SELECT count(*) FROM messages m WHERE m.mailbox_id=mb.id AND m.raw_ref LIKE 'append-%'),
                    (SELECT count(*) FROM tags t WHERE t.mailbox_id=mb.id AND
                      (t.name,t.total_count,t.imap_uid_next) IN (('Sub',1,3),('Empty',0,1)))
             FROM mailboxes mb WHERE mb.id=9345021", &[],
        ).await.unwrap();
        let state: Vec<i64> = (0..6).map(|i| row.get(i)).collect();
        assert_eq!(state,[4,1,1,1,1,2]);
    }).await;
}

#[tokio::test]
async fn hierarchy_hidden_selected_parent_denies_reads_and_mutations_until_restored() {
    exercise("imap-stale-parent", None, async |owner, client| {
        owner
            .execute(
                "UPDATE tags SET parent_id=get_tag_id('Reports',9345021)
                       WHERE mailbox_id=9345021 AND name='Project'",
                &[],
            )
            .await
            .unwrap();
        client.send("s SELECT Work/Project\r\n").await;
        client
            .expect_all("live", peer::selected("s", false, 2, 4444, 3))
            .await;
        let expose = "UPDATE tags SET imap_expose=$1 WHERE mailbox_id=9345021 AND name='Reports'";
        assert_eq!(owner.execute(expose, &[&false]).await.unwrap(), 1);
        for (command, error) in [
            ("UID FETCH 1:* (FLAGS)", "NO Server error"),
            ("UID SEARCH ALL", "NO Server error"),
            ("STORE 1 +FLAGS.SILENT (\\Seen)", "NO Store failed"),
            ("COPY 1 Inbox", "NO COPY failed"),
            ("MOVE 1 Inbox", "NO MOVE failed"),
            ("EXPUNGE", "NO Server error"),
            ("CLOSE", "NO Server error"),
        ] {
            client.send(format!("x {command}\r\n")).await;
            client.expect(command, &format!("x {error}")).await;
        }
        assert_eq!(owner.execute(expose, &[&true]).await.unwrap(), 1);
        client.send("u UID SEARCH ALL\r\n").await;
        client.expect("restored membership", "* SEARCH 1 2").await;
        client
            .expect("selection kept", "u OK SEARCH completed")
            .await;
        let intact: bool = owner
            .query_one(
                "SELECT mb.jmap_email_state=0 AND mb.used_bytes=0
               AND (SELECT count(*) FROM messages WHERE mailbox_id=mb.id AND
                    (id,is_read,is_deleted) IN ((9345109,false,false),(9345110,true,true))) = 2
               AND NOT EXISTS (SELECT FROM mailbox_audit_log WHERE mailbox_id=mb.id)
             FROM mailboxes mb WHERE mb.id=9345021",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert!(intact);
    })
    .await;
}

async fn send_literal(client: &mut peer::Peer, destination: &str, literal: &str) {
    client
        .send(format!("a APPEND {destination} {{{}}}\r\n", literal.len()))
        .await;
    client.expect("literal", "+ Ready for literal data").await;
    client.send(format!("{literal}\r\n")).await;
}

async fn assert_empty_dup(owner: &Client) {
    let intact: bool = owner.query_one(
        "SELECT mb.used_bytes=0 AND mb.jmap_email_state=0 AND mb.jmap_tag_state=0
           AND t.imap_uid_next=1 AND t.total_count=0
           AND NOT EXISTS (SELECT FROM messages WHERE mailbox_id=mb.id AND folder_id=t.id)
           AND NOT EXISTS (SELECT FROM imap_membership_uid_ledger WHERE tag_id=t.id)
           AND NOT EXISTS (SELECT FROM jmap_changes_journal WHERE mailbox_id=mb.id AND datatype='email')
         FROM mailboxes mb JOIN tags t ON t.mailbox_id=mb.id
         WHERE mb.id=9345021 AND mb.user_id=9345011 AND t.name='Dup'", &[],
    ).await.unwrap().get(0);
    assert!(intact);
}

async fn expect_date(client: &mut peer::Peer, seq: i64, uid: Option<i64>, date: &str) {
    let (command, prefix) = match uid {
        Some(uid) => (format!("UID FETCH {uid}"), format!("UID {uid} ")),
        None => (format!("FETCH {seq}"), String::new()),
    };
    client.send(format!("f {command} (INTERNALDATE)\r\n")).await;
    client
        .expect(
            &command,
            &format!("* {seq} FETCH ({prefix}INTERNALDATE \"{date}\")"),
        )
        .await;
    client.expect(&command, "f OK FETCH completed").await;
}

async fn expect_search(client: &mut peer::Peer, query: &str, expected: &str) {
    client.send(format!("q {query}\r\n")).await;
    client.expect(query, expected).await;
    client.expect(query, "q OK SEARCH completed").await;
}

// RFC 9051 APPEND, FETCH and SEARCH, #2125. One instant, two different local days.
#[tokio::test]
async fn append_internal_date_round_trip() {
    exercise("imap-append-date", None, async |owner, client| {
        const RAW: &str = concat!(
            "Date: Fri, 10 Oct 1997 10:00:00 +0000\r\n",
            "Reply-To: test@example.org\r\nSubject: same\r\n\r\nbody\r\n"
        );
        let start: SystemTime = owner.query_one("SELECT clock_timestamp()", &[])
            .await.unwrap().get(0);
        for (destination, uid) in [
            (r#"Dup (\Seen) "29-Feb-2000 23:45:01 -0330""#, 2),
            (r#"Dup "01-Mar-2000 03:15:01 +0000""#, 4),
        ] {
            send_literal(client, destination, RAW).await;
            client.expect("fresh UID", &format!("a OK [APPENDUID 7777 {uid}] APPEND completed")).await;
        }

        let peer::Peer::Plain(socket) = client else {
            panic!("plain fixture")
        };
        let addr = socket.get_ref().peer_addr().unwrap();
        client.send("z LOGOUT\r\n").await;
        client.expect("logout", "* BYE Logging out").await;
        client.expect("logout", "z OK LOGOUT completed").await;
        client.eof("logout").await;
        *client = peer::Peer::connect(addr, "plain").await;
        client.send("l LOGIN alice@imap3.test imap3-app-token-alice\r\n").await;
        client.expect("new login", &peer::login("l")).await;
        client.send("s SELECT Dup\r\n").await;
        client.expect_all("reconnect", peer::selected("s", false, 2, 7777, 5)).await;
        expect_date(client, 1, Some(2), "29-Feb-2000 23:45:01 -0330").await;
        expect_date(client, 2, None, "01-Mar-2000 03:15:01 +0000").await;
        for (query, result) in [
            ("SEARCH BEFORE 1-Mar-2000", "* SEARCH 1"),
            ("UID SEARCH BEFORE 29-Feb-2000", "* SEARCH"),
            ("UID SEARCH ON 29-Feb-2000", "* SEARCH 2"),
            ("SEARCH ON 1-Mar-2000", "* SEARCH 2"),
            ("UID SEARCH SINCE 1-Mar-2000", "* SEARCH 4"),
            ("SEARCH SINCE 29-Feb-2000", "* SEARCH 1 2"),
            ("UID SEARCH ON 1-Mar-2000 HEADER Reply-To test", "* SEARCH 4"),
            ("UID SEARCH SENTON 29-Feb-2000", "* SEARCH"),
        ] {
            expect_search(client, query, result).await;
        }

        send_literal(client, "Dup", RAW).await;
        client.expect("selected", "* 3 EXISTS").await;
        client.expect("omitted", "a OK [APPENDUID 7777 6] APPEND completed").await;
        let rows = owner.query(
            "SELECT mt.imap_uid AS uid, m.imap_uid AS original, m.id, m.received_at,
                    to_char(m.imap_internal_date, 'DD-Mon-YYYY HH24:MI:SS') AS civil, m.imap_internal_zone,
                    to_char(m.received_at AT TIME ZONE 'UTC', 'DD-Mon-YYYY HH24:MI:SS') || ' +0000' AS receipt,
                    m.is_read, m.body_text, mb.used_bytes, mb.jmap_email_state, mb.jmap_tag_state
               FROM mailboxes mb JOIN tags t ON t.mailbox_id=mb.id
               JOIN message_tags mt ON mt.tag_id=t.id AND mt.is_primary
               JOIN messages m ON (m.id,m.received_at)=(mt.message_id,mt.received_at)
                              AND m.mailbox_id=mb.id AND m.folder_id=t.id
               JOIN imap_membership_uid_ledger l ON l.active AND (l.tag_id,l.imap_uid,l.message_id,l.received_at)
                    =(t.id,mt.imap_uid,m.id,m.received_at)
               JOIN jmap_changes_journal j ON j.mailbox_id=mb.id AND j.datatype='email'
                                            AND j.entity_id=m.id AND j.op='created'
              WHERE mb.id=9345021 AND mb.user_id=9345011 AND t.name='Dup'
                AND m.received_at BETWEEN $1 AND clock_timestamp()
                AND m.tableoid=to_regclass('public.messages_'||to_char(m.received_at AT TIME ZONE 'UTC','YYYY_MM'))
                AND mt.tableoid=to_regclass('public.message_tags_'||to_char(mt.received_at AT TIME ZONE 'UTC','YYYY_MM'))
              ORDER BY mt.imap_uid",
            &[&start],
        ).await.unwrap();
        let expected = [
            (2, 1, Some("29-Feb-2000 23:45:01"), Some("-0330"), true),
            (4, 3, Some("01-Mar-2000 03:15:01"), Some("+0000"), false),
            (6, 5, None, None, false),
        ];
        assert_eq!(rows.len(), expected.len(), "receipt partitions, memberships and creates");
        for (row, (uid, original, date, zone, seen)) in rows.iter().zip(expected) {
            assert_eq!(row.get::<_, i64>("uid"), uid);
            assert_eq!(row.get::<_, i64>("original"), original);
            assert_eq!(row.get::<_, Option<&str>>("civil"), date);
            assert_eq!(row.get::<_, Option<&str>>("imap_internal_zone"), zone);
            assert_eq!(row.get::<_, bool>("is_read"), seen);
            assert_eq!(row.get::<_, &str>("body_text"), RAW);
            assert_eq!(row.get::<_, i64>("used_bytes"), 3 * RAW.len() as i64);
            assert_eq!(row.get::<_, i64>("jmap_email_state"), 3);
            assert_eq!(row.get::<_, i64>("jmap_tag_state"), 3);
        }
        let omitted: &str = rows[2].get("receipt");
        expect_date(client, 3, Some(6), omitted).await;
        expect_search(client, &format!("UID SEARCH UID 6 ON {}", omitted.split_once(' ').unwrap().0), "* SEARCH 6").await;
        let receipt: &str = rows[0].get("receipt");
        expect_search(client, &format!("UID SEARCH UID 2 SENTON {}", receipt.split_once(' ').unwrap().0), "* SEARCH 2").await;

        client.send("m UID MOVE 2,4 Empty\r\n").await;
        client.expect("mapping", "* OK [COPYUID 6666 2,4 1,2] MOVE completed").await;
        client.expect("first removal", "* 1 EXPUNGE").await;
        client.expect("second removal", "* 1 EXPUNGE").await;
        client.expect("move", "m OK MOVE completed").await;
        expect_search(client, "UID SEARCH ALL", "* SEARCH 6").await;
        client.send("s SELECT Empty\r\n").await;
        client.expect("switch", peer::CLOSED).await;
        client.expect_all("destination", peer::selected("s", false, 2, 6666, 3)).await;
        expect_date(client, 1, Some(1), "29-Feb-2000 23:45:01 -0330").await;
        expect_date(client, 2, Some(2), "01-Mar-2000 03:15:01 +0000").await;
        expect_search(client, "SEARCH ON 29-Feb-2000", "* SEARCH 1").await;
        expect_search(client, "UID SEARCH ON 1-Mar-2000", "* SEARCH 2").await;
        let moved = owner.query(
            "SELECT mt.imap_uid, m.id, m.received_at
               FROM messages m JOIN message_tags mt ON (m.id,m.received_at)=(mt.message_id,mt.received_at)
               JOIN tags t ON t.id=mt.tag_id AND t.mailbox_id=m.mailbox_id
              WHERE m.mailbox_id=9345021 AND t.name='Empty' AND mt.is_primary ORDER BY mt.imap_uid",
            &[],
        ).await.unwrap();
        assert_eq!(moved.len(), 2);
        for ((after, before), uid) in moved.iter().zip(&rows).zip([1, 2]) {
            assert_eq!(after.get::<_, i64>("imap_uid"), uid);
            assert_eq!(after.get::<_, i64>("id"), before.get::<_, i64>("id"));
            assert_eq!(after.get::<_, SystemTime>("received_at"), before.get::<_, SystemTime>("received_at"));
        }
        client.send("s SELECT INBOX\r\n").await;
        client.expect("switch", peer::CLOSED).await;
        client.expect_all("legacy", peer::selected("s", false, 6, 1111, 21)).await;
        expect_date(client, 1, Some(3), "04-Mar-2025 10:20:30 +0000").await;
        expect_search(client, "UID SEARCH ON 4-Mar-2025", "* SEARCH 3").await;
        let controls = owner.query_one(
            "SELECT (SELECT imap_internal_date IS NULL AND imap_internal_zone IS NULL
                       FROM messages WHERE mailbox_id=9345021 AND id=9345101),
                    (SELECT count(*)=1 AND bool_and(id=9345111 AND body_text='bob secret'
                            AND imap_internal_date IS NULL AND imap_internal_zone IS NULL)
                       FROM messages WHERE mailbox_id=9345022)",
            &[],
        ).await.unwrap();
        assert!(controls.get::<_, bool>(0), "legacy pair");
        assert!(controls.get::<_, bool>(1), "other mailbox");
    }).await;
}

#[tokio::test]
async fn append_internal_date_boundaries() {
    exercise("imap-append-date-bounds", None, async |owner, client| {
        for date in [
            "29-Feb-1900 12:00:00 +0000",
            "01-Jan-0000 00:00:00 +0000",
            "01-Jan-2000 00:00:00 +0060",
            "01-Jan-2000 00:00:00 -2400",
            "31-Dec-9999 23:59:60 +2359",
        ] {
            client
                .send(format!("a APPEND Dup \"{date}\" {{4}}\r\n"))
                .await;
            client.expect(date, "a BAD Invalid APPEND arguments").await;
        }
        client.send("n NOOP\r\n").await;
        client
            .expect("still synchronized", "n OK NOOP completed")
            .await;
        assert_empty_dup(owner).await;
        for (date, uid) in [
            (" 1-jAn-0001 00:00:00 +2359", 2),
            ("31-Dec-9999 23:59:59 -2359", 4),
            ("01-Jan-2099 00:15:02 -0000", 6),
        ] {
            send_literal(client, &format!("Dup \"{date}\""), "data").await;
            client
                .expect(
                    date,
                    &format!("a OK [APPENDUID 7777 {uid}] APPEND completed"),
                )
                .await;
        }
        client.send("s SELECT Dup\r\n").await;
        client
            .expect_all("bounds", peer::selected("s", false, 3, 7777, 7))
            .await;
        expect_date(client, 1, Some(2), "01-Jan-0001 00:00:00 +2359").await;
        expect_date(client, 2, Some(4), "31-Dec-9999 23:59:59 -2359").await;
        expect_date(client, 3, Some(6), "01-Jan-2099 00:15:02 -0000").await;
        expect_search(client, "UID SEARCH ON 1-Jan-0001", "* SEARCH 2").await;
        expect_search(client, "SEARCH SINCE 31-Dec-9999", "* SEARCH 2").await;
        expect_search(client, "UID SEARCH BEFORE 1-Jan-0001", "* SEARCH").await;
        expect_search(client, "UID SEARCH ON 1-Jan-2099", "* SEARCH 6").await;
        client
            .send("m UID STORE 6 +FLAGS.SILENT (\\Flagged)\r\n")
            .await;
        client.expect("flag update", "m OK STORE completed").await;
        expect_search(client, "UID SEARCH FLAGGED ON 1-Jan-2099", "* SEARCH 6").await;
        expect_date(client, 3, Some(6), "01-Jan-2099 00:15:02 -0000").await;
        for invalid in ["ON 1-Jan-0000", "SINCE 29-Feb-1900", "SENTON 1-Jan-0001"] {
            client.send(format!("q SEARCH {invalid}\r\n")).await;
            client.expect(invalid, "q BAD Invalid date in SEARCH").await;
        }
    })
    .await;
}

async fn check_nested_mime_seen(owner: &Client, downloaded: bool) {
    let rows = owner.query(
        "SELECT mt.imap_uid, m.is_read, t.unread_count, mb.jmap_email_state,
                (SELECT count(*) FROM jmap_changes_journal j WHERE j.mailbox_id=mb.id
                 AND j.datatype='email' AND j.entity_id=m.id AND j.op='updated')
           FROM mailboxes mb JOIN tags t ON t.mailbox_id=mb.id
           JOIN message_tags mt ON mt.tag_id=t.id AND mt.is_primary
           JOIN messages m ON (m.id,m.received_at)=(mt.message_id,mt.received_at) AND m.mailbox_id=mb.id
          WHERE mb.id=9345021 AND mb.user_id=9345011 AND t.name='Dup' ORDER BY mt.imap_uid",
        &[],
    ).await.unwrap();
    assert_eq!(rows.len(), 4);
    for (row, uid) in rows.iter().zip([2_i64, 4, 6, 8]) {
        let seen = downloaded && uid == 2;
        assert_eq!(row.get::<_, i64>(0), uid);
        assert_eq!(row.get::<_, bool>(1), seen, "UID {uid}");
        assert_eq!(row.get::<_, i32>(2), 4 - i32::from(downloaded));
        assert_eq!(row.get::<_, i64>(3), 4 + i64::from(downloaded));
        assert_eq!(row.get::<_, i64>(4), i64::from(seen));
    }
}

#[tokio::test]
async fn nested_mime_fetch_preflights_all_rows_and_marks_only_downloaded_messages() {
    // RFC 9051 BODY[section], BODY.PEEK[section], body-type-msg and section-msgtext.
    // Use an independently framed literal and observe committed changes via the owner.
    exercise_transport("imap-nested-mime", None, "tls", async |owner, client| {
        let wrapper = "Content-Type: message/rfc822\r\nContent-Disposition: attachment\r\n\r\n";
        let mime = "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n";
        let subject = "Subject: inner\r\n\tfold\r\n";
        let header = format!("From: a@inside.test\r\n{subject}{mime}");
        let inner = format!("{header}YWJj");
        let raw = format!(
            "Subject: outer\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
             --b\r\n\r\nbefore\r\n--b\r\n{wrapper}{inner}\r\n--b\r\n\r\nafter\r\n--b--\r\n"
        );
        // This legacy encoded wrapper looks like headers but is not traversable.
        let opaque_body = "Subject: decoy\r\n\r\nab=3D";
        let opaque = format!(
            "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n{opaque_body}"
        );
        let malformed = format!("{wrapper}Subject: truncated\r\n");
        let deep = format!("{}\r\ntext", wrapper.repeat(setjoin_imap::fetch_body_budget_guard::MAX_MIME_DEPTH));
        for (uid, literal) in [(2, &raw), (4, &opaque), (6, &malformed), (8, &deep)] {
            send_literal(client, "Dup", literal).await;
            client.expect("assigned UID", &format!("a OK [APPENDUID 7777 {uid}] APPEND completed")).await;
        }
        client.send("x EXAMINE Dup\r\n").await;
        client.expect_all("read only", peer::selected("x", true, 4, 7777, 9)).await;
        client.send("r FETCH 1 BODY[2.1]\r\n").await;
        client.expect("read only body", "* 1 FETCH (BODY[2.1] {4}\r\nYWJj)").await;
        client.expect("read only", "r OK FETCH completed").await;
        client.send("s SELECT Dup\r\n").await;
        client.expect("switch", peer::CLOSED).await;
        client.expect_all("writable", peer::selected("s", false, 4, 7777, 9)).await;

        let from = r#"((NIL NIL "a" "inside.test"))"#;
        let envelope = format!(r#"(NIL "inner fold" {from} {from} {from} NIL NIL NIL NIL NIL)"#);
        let message = format!(r#""MESSAGE" "RFC822" NIL NIL NIL "7BIT" {} {envelope}"#, inner.len());
        let plain = r#""TEXT" "PLAIN" NIL NIL NIL "7BIT""#;
        let leaf = r#""TEXT" "PLAIN" NIL NIL NIL "BASE64" 4 1"#;
        let summary = format!(r#"BODY (({plain} 6 1)({message} ({leaf}) 7)({plain} 5 1) "MIXED")"#);
        let structure = format!(
            r#"BODYSTRUCTURE (({plain} 6 1 NIL NIL)({message} ({leaf} NIL NIL) 7 NIL ("ATTACHMENT" NIL))({plain} 5 1 NIL NIL) "MIXED" ("BOUNDARY" "b") NIL)"#
        );
        client.send("b UID FETCH 2 (BODY BODYSTRUCTURE FLAGS)\r\n").await;
        client.expect("complete structures", &format!("* 1 FETCH (UID 2 {summary} {structure} FLAGS ())")).await;
        client.expect("structures", "b OK FETCH completed").await;

        for (section, expected) in [
            ("2", inner.as_str()), ("2.MIME", wrapper), ("2.HEADER", &header),
            ("2.HEADER.FIELDS (subject)", &format!("{subject}\r\n")),
            ("2.HEADER.FIELDS.NOT (Subject)", &format!("From: a@inside.test\r\n{mime}")),
            ("2.TEXT", "YWJj"), ("2.1.MIME", mime), ("3", "after"), ("2.1", "YWJj"),
        ] {
            client.send(format!("p UID FETCH 2 BODY.PEEK[{section}]\r\n")).await;
            client.expect(section, &format!("* 1 FETCH (UID 2 BODY[{section}] {{{}}}\r\n{expected})", expected.len())).await;
            client.expect(section, "p OK FETCH completed").await;
        }
        client.send("o UID FETCH 4 (BODY.PEEK[1] BODY[1.HEADER] BODY[1.1])\r\n").await;
        client.expect("no encoded child", &format!(
            "* 2 FETCH (UID 4 BODY[1] {{{}}}\r\n{opaque_body} BODY[1.HEADER] NIL BODY[1.1] NIL)", opaque_body.len()
        )).await;
        client.expect("original only", "o OK FETCH completed").await;
        for bad in [6, 8] {
            client.send(format!("f UID FETCH 2,{bad} (BODY[2.1] BODYSTRUCTURE)\r\n")).await;
            client.expect("no partial publication", "f NO Server error").await;
        }
        client.send("i UID FETCH 2 (BODY[2.1] BODY[2.0.HEADER])\r\n").await;
        client.expect("invalid path before mutation", "i BAD Unsupported BODY section").await;
        for command in ["FETCH 1 BODY[] FLAGS", "UID FETCH 2 (FAST BODY[])"] {
            client.send(format!("i {command}\r\n")).await;
            client.expect(command, "i BAD Invalid FETCH data item").await;
        }
        client.send("i UID FETCH 2 BODY[](CHANGEDSINCE 1)\r\n").await;
        client.expect("missing separator", "i BAD Invalid FETCH modifier").await;
        check_nested_mime_seen(owner, false).await;
        // A valid part on UID 2 and an absent path on UID 4 in the same command.
        for implicit in [" FLAGS (\\Seen)", ""] {
            client.send("d UID FETCH 2,4 BODY[2.1]<1.2>\r\n").await;
            client.expect("encoded partial", &format!("* 1 FETCH (UID 2 BODY[2.1]<1> {{2}}\r\nWJ{implicit})")).await;
            client.expect("missing part", "* 2 FETCH (UID 4 BODY[2.1]<1> NIL)").await;
            client.expect("download", "d OK FETCH completed").await;
            check_nested_mime_seen(owner, true).await;
        }
    }).await;
}

async fn search_id(client: &mut peer::Peer, uid: bool, value: &str, expected: &str) {
    let mode = if uid { "UID " } else { "" };
    client
        .send(format!("q {mode}SEARCH HEADER Message-ID \"{value}\"\r\n"))
        .await;
    client.expect(value, expected).await;
    client.expect(value, "q OK SEARCH completed").await;
}

async fn expect_envelope_id(
    owner: &Client,
    client: &mut peer::Peer,
    folder: &str,
    seq: i64,
    uid: i64,
    subject: &str,
    expected_id: &str,
) {
    let date: String = owner.query_one(
        "SELECT to_char(m.received_at AT TIME ZONE 'UTC','Dy, DD Mon YYYY HH24:MI:SS') || ' +0000'
           FROM messages m JOIN message_tags mt ON (mt.message_id,mt.received_at)=(m.id,m.received_at)
           JOIN tags t ON t.id=mt.tag_id AND t.mailbox_id=m.mailbox_id
          WHERE m.mailbox_id=9345021 AND t.name=$1 AND mt.is_primary AND mt.imap_uid=$2",
        &[&folder,&uid],
    ).await.unwrap().get(0);
    client.send(format!("e UID FETCH {uid} ENVELOPE\r\n")).await;
    client.expect("exact envelope", &format!(
        "* {seq} FETCH (UID {uid} ENVELOPE (\"{date}\" \"{subject}\" NIL NIL NIL NIL NIL NIL NIL \"{expected_id}\"))"
    )).await;
    client.expect("envelope", "e OK FETCH completed").await;
}

// COPY applies the default 30-day retention period to the APPEND receipt
// time. Simulate passage of that period only for the two verified copies.
// The update requires both still-active, finite delete tags before changing
// either. Explicit holds and the policy itself are outside this fixture.
async fn expire_append_copies(owner: &Client, raw: &str, external_id: &str) -> u64 {
    owner.execute(
        "WITH protected AS MATERIALIZED (
           SELECT m.id, m.received_at, r.policy_id, r.expires_at, mt.imap_uid
             FROM messages m
             JOIN mailboxes mb ON mb.id=m.mailbox_id AND mb.user_id=9345011 AND mb.domain_id=9345001
             JOIN tags dst ON dst.mailbox_id=mb.id AND dst.id=m.folder_id
                          AND dst.name='Empty' AND dst.imap_uid_validity=6666
             JOIN message_tags mt ON (mt.message_id,mt.received_at)=(m.id,m.received_at)
                                 AND mt.tag_id=dst.id AND mt.is_primary AND mt.imap_uid=m.imap_uid
             JOIN messages src ON src.mailbox_id=mb.id AND src.received_at=m.received_at
                              AND src.raw_ref=m.raw_ref AND src.id<>m.id AND src.body_text=m.body_text
                              AND src.message_id=m.message_id AND src.imap_append_message_id=m.imap_append_message_id
             JOIN tags orig ON orig.mailbox_id=mb.id AND orig.id=src.folder_id
                           AND orig.name='Dup' AND orig.imap_uid_validity=7777
             JOIN message_retention_tags r ON (r.message_id,r.received_at)=(m.id,m.received_at)
             JOIN retention_policies p ON p.id=r.policy_id AND p.domain_id IS NULL
                                       AND p.is_default AND p.action='delete' AND p.retain_days=30
            WHERE m.mailbox_id=9345021 AND m.body_text=$1 AND m.imap_append_message_id=$2
              AND (mt.imap_uid,src.imap_uid) IN ((3,1),(4,3))
              AND m.raw_ref=format('append-9345021-%s-%s',orig.id,src.imap_uid)
              AND m.message_id=format('<append-%s@setjoin.local>',src.imap_uid)
              AND NOT mb.litigation_hold AND NOT m.held AND NOT src.held
              AND isfinite(r.expires_at) AND r.expires_at>now()
              AND r.expires_at=m.received_at+interval '30 days'
            FOR UPDATE OF r
         )
         UPDATE message_retention_tags r SET expires_at=now()-interval '1 day'
           FROM protected v
          WHERE (r.message_id,r.received_at,r.policy_id,r.expires_at)=(v.id,v.received_at,v.policy_id,v.expires_at)
            AND (SELECT array_agg(imap_uid ORDER BY imap_uid) FROM protected)=ARRAY[3,4]::bigint[]",
        &[&raw,&external_id],
    ).await.unwrap()
}

#[tokio::test]
async fn append_message_id_survives_imaps_repeats_copy_and_raw_fetch() {
    exercise_transport("imap-append-id", None, "tls", async |owner, client| {
        const ID: &str = "<Case.42+tag@Example.test>";
        const RAW: &str = concat!(
            "From: sender@example.test\r\n",
            "Subject: SJ78-4F29 Before\r\n",
            "mEsSaGe-Id: (outer <ignored@example.test>)\r\n",
            "\t<Case.42+tag@Example.test> (last)\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=parts\r\n\r\n",
            "--parts\r\nContent-Type: text/plain\r\n\r\n",
            "Message-ID: <body@example.test>\r\n",
            "--parts\r\nContent-Type: application/octet-stream\r\n",
            "Content-Disposition: attachment; filename=\"data.bin\"\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\nb25l\r\n--parts--\r\n"
        );
        client.send("s SELECT Dup\r\n").await;
        client.expect_all("selected", peer::selected("s",false,0,7777,1)).await;
        for (destination, count, validity, uid) in [
            (r#"Dup (\Seen \Flagged) "29-Feb-2000 23:45:01 -0330""#,1,7777,2),
            (r#"Dup "01-Jan-2099 00:15:02 +1245""#,2,7777,4),
            (r"Empty (\Draft)",0,6666,2),
        ] {
            send_literal(client, destination, RAW).await;
            if count > 0 {
                client.expect("selected count", &format!("* {count} EXISTS")).await;
            }
            client.expect("fresh append", &format!("a OK [APPENDUID {validity} {uid}] APPEND completed")).await;
        }
        search_id(client,true,"<case.42+tag@example.test>","* SEARCH 2 4").await;
        search_id(client,false,ID,"* SEARCH 1 2").await;
        for decoy in ["<ignored@example.test>", "<body@example.test>", "<append-1@setjoin.local>"] {
            search_id(client,true,decoy,"* SEARCH").await;
        }
        expect_envelope_id(owner,client,"Dup",1,2,"SJ78-4F29 Before",ID).await;
        expect_date(client, 1, Some(2), "29-Feb-2000 23:45:01 -0330").await;
        expect_date(client, 2, Some(4), "01-Jan-2099 00:15:02 +1245").await;
        let checks = AssertUnwindSafe(async {
            client.send("c UID COPY 2,4 Empty\r\n").await;
            client.expect("mapped independently", "* OK [COPYUID 6666 2,4 3,4] COPY completed").await;
            client.expect("copy", "c OK COPY completed").await;
            client.send("t SELECT Empty\r\n").await;
            client.expect("switch", peer::CLOSED).await;
            client.expect_all("destination", peer::selected("t",false,3,6666,5)).await;
            expect_date(client, 2, Some(3), "29-Feb-2000 23:45:01 -0330").await;
            expect_date(client, 3, Some(4), "01-Jan-2099 00:15:02 +1245").await;
            expect_search(client, "UID SEARCH UID 3:4 ON 29-Feb-2000", "* SEARCH 3").await;
            expect_search(client, "SEARCH UID 3:4 ON 1-Jan-2099", "* SEARCH 3").await;
            search_id(client,true,ID,"* SEARCH 2 3 4").await;
            expect_envelope_id(owner,client,"Empty",2,3,"SJ78-4F29 Before",ID).await;
            client.send("f UID FETCH 2:4 (FLAGS BODY.PEEK[] BODY.PEEK[2] RFC822.SIZE)\r\n").await;
            for (seq,uid,flags) in [(1,2,r"\Draft"),(2,3,r"\Seen \Flagged"),(3,4,"")] {
                client.expect("original bytes and attachment", &format!(
                    "* {seq} FETCH (UID {uid} FLAGS ({flags}) BODY[] {{{0}}}\r\n{RAW} BODY[2] {{4}}\r\nb25l RFC822.SIZE {0})", RAW.len()
                )).await;
            }
            client.expect("raw", "f OK FETCH completed").await;
            let rows = owner.query(
                "SELECT t.name,mt.imap_uid,m.id,m.message_id,m.imap_append_message_id,
                        m.raw_ref,m.thread_id,m.body_text,m.size_bytes,m.is_read,m.is_flagged,m.is_draft,
                        get_tag_id('Dup',m.mailbox_id),get_tag_id('Empty',m.mailbox_id)
                   FROM messages m JOIN message_tags mt ON (mt.message_id,mt.received_at)=(m.id,m.received_at)
                   JOIN tags t ON t.id=mt.tag_id AND t.mailbox_id=m.mailbox_id
                  WHERE m.mailbox_id=9345021 AND mt.is_primary AND t.name IN ('Dup','Empty')
                  ORDER BY t.name,mt.imap_uid", &[],
            ).await.unwrap();
            let expected = [
                ("Dup",2,1,12usize,true,false), ("Dup",4,3,12,false,false),
                ("Empty",2,1,13,false,true), ("Empty",3,1,12,true,false), ("Empty",4,3,12,false,false),
            ];
            assert_eq!(rows.len(), expected.len());
            let mut ids = std::collections::HashSet::new();
            for (row,(folder,uid,next,source,seen,draft)) in rows.iter().zip(expected) {
                let source_tag: i64 = row.get(source);
                let reference = format!("append-9345021-{source_tag}-{next}");
                assert_eq!(row.get::<_, &str>(0), folder);
                assert_eq!(row.get::<_, i64>(1), uid);
                assert!(ids.insert(row.get::<_, i64>(2)));
                assert_eq!(row.get::<_, &str>(3), format!("<append-{next}@setjoin.local>"));
                assert_eq!(row.get::<_, &str>(4), ID);
                assert_eq!(row.get::<_, &str>(5), reference);
                assert_eq!(row.get::<_, &str>(6), reference);
                assert_eq!(row.get::<_, &str>(7), RAW);
                assert_eq!(row.get::<_, i64>(8), RAW.len() as i64);
                assert_eq!(row.get::<_, bool>(9), seen);
                assert_eq!(row.get::<_, bool>(10), seen);
                assert_eq!(row.get::<_, bool>(11), draft);
            }
            let mb = owner.query_one(
                "SELECT used_bytes,jmap_email_state,jmap_tag_state FROM mailboxes WHERE id=9345021 AND user_id=9345011", &[],
            ).await.unwrap();
            assert_eq!(mb.get::<_, i64>(0),5*RAW.len() as i64);
            assert_eq!((mb.get::<_,i64>(1),mb.get::<_,i64>(2)),(5,5));

            // A pre-upgrade row can contain a valid wire ID but have no projection.
            // Never derive one by searching body_text during a read or a COPY.
            assert_eq!(owner.execute(
                "UPDATE messages SET imap_append_message_id=NULL WHERE mailbox_id=9345021 AND id=$1",
                &[&rows[2].get::<_,i64>(2)],
            ).await.unwrap(),1);
            search_id(client,true,ID,"* SEARCH 3 4").await;
            search_id(client,true,"<append-1@setjoin.local>","* SEARCH 2").await;
            expect_envelope_id(owner,client,"Empty",1,2,"SJ78-4F29 Before","<append-1@setjoin.local>").await;
            client.send("g UID FETCH 2 BODY.PEEK[]\r\n").await;
            client.expect("legacy wire", &format!("* 1 FETCH (UID 2 BODY[] {{{}}}\r\n{RAW})",RAW.len())).await;
            client.expect("wire", "g OK FETCH completed").await;
        }).catch_unwind().await;
        let expired = expire_append_copies(owner, RAW, ID).await;
        if let Err(error) = checks {
            std::panic::resume_unwind(error);
        }
        assert_eq!(expired, 2, "both copies must have active default retention before expiry");
    }).await;

    // Exercise the normal teardown and a subsequent session from the same
    // seed. Neither the prior memberships nor their UID allocations survive.
    exercise("imap-append-id-replay", None, async |_, client| {
        client.send("s SELECT Empty\r\n").await;
        client
            .expect_all("clean replay", peer::selected("s", false, 0, 6666, 1))
            .await;
        search_id(client, true, "<Case.42+tag@Example.test>", "* SEARCH").await;
        send_literal(
            client,
            "Empty",
            "Message-ID: <Case.42+tag@Example.test>\r\n\r\nreplay",
        )
        .await;
        client.expect("fresh membership", "* 1 EXISTS").await;
        client
            .expect("first UID", "a OK [APPENDUID 6666 2] APPEND completed")
            .await;
        search_id(client, true, "<Case.42+tag@Example.test>", "* SEARCH 2").await;
    })
    .await;
}

#[tokio::test]
async fn append_message_id_invalid_headers_keep_the_internal_fallback_and_reject_nul() {
    exercise("imap-append-invalid-id", None, async |owner,client| {
        let rows = [
            "Subject: bad\r\nMessage-ID: <bad@example.test>\r\nMESSAGE-id: <bad@example.test>\r\n\r\nbody".to_owned(),
            "Subject: bad\r\nMessage-ID: <bad@example.test> (unclosed\r\n\r\nbody".to_owned(),
            "Subject: bad\r\nMessage-ID: <bad@example.test>\r\n".to_owned(),
            "Subject: bad\r\nMessage-ID: <bad@\r\n example.test>\r\n\r\nbody".to_owned(),
            "Subject: bad\r\n\r\nMessage-ID: <bad@example.test>\r\n".to_owned(),
            "Content-Type: message/rfc822\r\n\r\nMessage-ID: <bad@example.test>\r\n\r\nnested".to_owned(),
            format!("Message-ID: <{}@example.test>\r\n\r\nbody","x".repeat(512)),
            format!("Message-ID: <bad@example.test>\r\n{}\r\nbody",format!("X: {}\r\n","x".repeat(900)).repeat(74)),
        ];
        for (index, literal) in rows.iter().enumerate() {
            send_literal(client,"Dup",literal).await;
            let uid = (index+1)*2;
            client.expect("fallback", &format!("a OK [APPENDUID 7777 {uid}] APPEND completed")).await;
        }
        let total = rows.len() as i64;
        let next = total*2+1;
        client.send("s SELECT Dup\r\n").await;
        client.expect_all("selected",peer::selected("s",false,total,7777,next)).await;
        search_id(client,true,"example.test","* SEARCH").await;
        search_id(client,true,"<append-1@setjoin.local>","* SEARCH 2").await;
        expect_envelope_id(owner,client,"Dup",1,2,"bad","<append-1@setjoin.local>").await;
        let rejected = "Message-ID: <valid@example.test>\r\n\r\nbad\0body";
        send_literal(client,"Dup",rejected).await;
        client.expect("NUL is not a fallback", "a NO APPEND failed").await;
        let stored = owner.query(
            "SELECT m.imap_append_message_id,m.message_id,m.body_text,m.size_bytes
               FROM messages m JOIN tags t ON t.id=m.folder_id AND t.mailbox_id=m.mailbox_id
              WHERE m.mailbox_id=9345021 AND t.name='Dup' ORDER BY m.imap_uid", &[],
        ).await.unwrap();
        assert_eq!(stored.len(), rows.len());
        for (i,(row,raw)) in stored.iter().zip(&rows).enumerate() {
            assert_eq!(row.get::<_,Option<String>>(0), None);
            assert_eq!(row.get::<_,&str>(1),format!("<append-{}@setjoin.local>",i*2+1));
            assert_eq!(row.get::<_,&str>(2),raw.as_str());
            assert_eq!(row.get::<_,i64>(3),raw.len() as i64);
        }
        let charge: i64 = rows.iter().map(|s| s.len() as i64).sum();
        let state = owner.query_one(
            "SELECT mb.used_bytes,mb.jmap_email_state,t.imap_uid_next,t.total_count::bigint,
                    (SELECT count(*) FROM jmap_changes_journal j WHERE j.mailbox_id=mb.id AND j.datatype='email')
               FROM mailboxes mb JOIN tags t ON t.mailbox_id=mb.id
              WHERE mb.id=9345021 AND mb.user_id=9345011 AND t.name='Dup'", &[],
        ).await.unwrap();
        assert_eq!((0..5).map(|i|state.get::<_,i64>(i)).collect::<Vec<_>>(),[charge,total,next,total,total]);
    }).await;
}

#[tokio::test]
async fn append_message_id_fetch_budget_charges_the_projected_value() {
    exercise("imap-append-id-budget", None, async |owner, client| {
        let id = format!("<{}@x>", "b".repeat(508));
        let literal = format!("Subject: s\r\nMessage-ID: {id}\r\n\r\nexample");
        send_literal(client, "Dup", &literal).await;
        client
            .expect("UID", "a OK [APPENDUID 7777 2] APPEND completed")
            .await;
        client.send("s SELECT Dup\r\n").await;
        client
            .expect_all("selected", peer::selected("s", false, 1, 7777, 3))
            .await;
        // Two empty JSON arrays consume four bytes, subject consumes one.
        // The internal ID would fit at either setting. Use a non-rendered
        // field to make the projection limit independent of the reply size.
        let exact = 65536 - 4 - 1 - id.len() as i32;
        let set = "UPDATE messages SET references_hdr=repeat('r',$1) WHERE mailbox_id=9345021
                   AND folder_id=get_tag_id('Dup',9345021) AND imap_uid=1";
        assert_eq!(owner.execute(set, &[&(exact + 1)]).await.unwrap(), 1);
        client.send("f UID FETCH 2 (ENVELOPE BODY[])\r\n").await;
        client
            .expect("one byte over, no partial response", "f NO Server error")
            .await;
        client.send("u UID SEARCH UNSEEN\r\n").await;
        client
            .expect("failed FETCH kept unread", "* SEARCH 2")
            .await;
        client.expect("unseen", "u OK SEARCH completed").await;
        assert_eq!(owner.execute(set, &[&exact]).await.unwrap(), 1);
        expect_envelope_id(owner, client, "Dup", 1, 2, "s", &id).await;
    })
    .await;
}

#[tokio::test]
async fn append_message_id_and_effects_roll_back_on_commit_loss() {
    exercise(
        "imap-append-id-commit",
        Some(CommitCut::BeforeCommit),
        async |owner, client| {
            client.send("s SELECT Dup\r\n").await;
            client
                .expect_all("selected", peer::selected("s", false, 0, 7777, 1))
                .await;
            send_literal(
                client,
                r#"Dup "29-Feb-2000 23:45:01 -0330""#,
                "Message-ID: <rolled-back@example.test>\r\n\r\nbody",
            )
            .await;
            client
                .expect("no EXISTS or APPENDUID", "a NO APPEND failed")
                .await;
            search_id(client, true, "rolled-back@example.test", "* SEARCH").await;
            expect_search(client, "UID SEARCH ON 29-Feb-2000", "* SEARCH").await;
            assert_empty_dup(owner).await;
        },
    )
    .await;
}
