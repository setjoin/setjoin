//! Transport, parser, admission and live mailbox integration scenarios.
use crate::common;
use common::*;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};

struct Running {
    addr: std::net::SocketAddr,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}
async fn start(server: setjoin_imap::Server) -> Running {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    Running { addr, stop, task }
}
impl Running {
    async fn finish(self) {
        self.stop.send(true).unwrap();
        self.task.await.unwrap().unwrap();
    }
}

async fn read_for(socket: &mut TcpStream, wait: Duration) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, socket.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => out.extend_from_slice(&chunk[..n]),
            _ => return out,
        }
    }
}
async fn say(socket: &mut TcpStream, request: &str, until: &str) -> String {
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut chunk))
            .await
            .expect("reply timed out")
            .unwrap();
        assert!(n > 0, "closed: {}", String::from_utf8_lossy(&out));
        out.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&out).into_owned();
        if text.lines().any(|l| l.starts_with(until)) && text.ends_with("\r\n") {
            return text;
        }
    }
}

async fn fixture(case: &str) -> (setjoin_conformance::harness::Db, tokio_postgres::Client) {
    let db = setjoin_conformance::harness::Db::for_case(case).expect("disposable PostgreSQL");
    let owner = db.connect().await.unwrap();
    seed(&owner).await;
    let hashes: serde_json::Value =
        serde_json::from_str(include_str!("../oracle/password-hashes.json")).unwrap();
    reset_fixture(&owner, &hashes).await;
    (db, owner)
}
async fn cleanup(owner: &tokio_postgres::Client) {
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
}

const LOGIN: &str = "l1 LOGIN \"alice@imap1.test\" \"IMAP1-correct-password!\"\r\n";

#[tokio::test]
async fn no_command_answers_a_serverbug_and_unknown_stays_bad() {
    let (db, owner) = fixture("imap-staged").await;
    let running = start(server(&db, "plain")).await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    say(&mut socket, LOGIN, "l1 ").await;
    // IDLE and APPEND continuations have dedicated socket tests.
    for command in [
        "LIST \"\" \"*\"",
        "STATUS Inbox (MESSAGES)",
        "EXPUNGE",
        "CREATE X",
        "DELETE X",
        "RENAME X Y",
        "MOVE 1 Sent",
        "COPY 1 Sent",
        "CLOSE",
        "UID COPY 1 Sent",
    ] {
        let reply = say(&mut socket, &format!("x {command}\r\n"), "x ").await;
        assert!(!reply.contains("SERVERBUG"), "{command}: {reply}");
    }
    assert_eq!(
        say(&mut socket, "y XYZZY\r\n", "y ").await,
        "y BAD Command not implemented\r\n"
    );
    drop(socket);
    running.finish().await;
    cleanup(&owner).await;
}

#[tokio::test]
async fn invalid_uid_metadata_never_publishes_a_snapshot() {
    let (db, owner) = fixture("imap-zero-validity").await;
    let running = start(server(&db, "plain")).await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    say(&mut socket, LOGIN, "l1 ").await;
    assert_eq!(
        say(&mut socket, "g STATUS Gap (UIDNEXT)\r\n", "g ").await,
        "* STATUS \"Gap\" (UIDNEXT 1)\r\ng OK STATUS completed\r\n"
    );
    for (validity, next, item) in [
        (0_i64, 5_i64, "UIDVALIDITY"),
        (4294967296, 5, "UIDVALIDITY"),
        (1, 4294967296, "UIDNEXT"),
    ] {
        owner
            .execute(
                "UPDATE tags SET imap_uid_validity = $1, imap_uid_next = $2 \
                 WHERE mailbox_id = 9343021 AND name = 'Zero'",
                &[&validity, &next],
            )
            .await
            .unwrap();
        let status = format!("a STATUS Zero (MESSAGES {item})\r\n");
        assert_eq!(
            say(&mut socket, &status, "a ").await,
            "a NO Server error\r\n"
        );
        assert_eq!(
            say(&mut socket, "b SELECT Zero\r\n", "b ").await,
            "b NO Server error\r\n"
        );
        assert_eq!(
            say(&mut socket, "c UID FETCH 1 FLAGS\r\n", "c ").await,
            "c NO No mailbox selected\r\n"
        );
    }
    drop(socket);
    running.finish().await;
    cleanup(&owner).await;
}

#[tokio::test]
async fn plaintext_peer_on_the_implicit_tls_listener_is_dropped_silently() {
    let (db, owner) = fixture("imap-tls-plaintext").await;
    let running = start(server(&db, "tls")).await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    socket.write_all(b"a1 NOOP\r\n").await.unwrap();
    let mut buf = [0u8; 256];
    let got = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut buf))
        .await
        .expect("server must end the handshake");
    // A TLS alert (handshake failure) or a plain close; never IMAP text.
    if let Ok(n) = got {
        assert!(
            !String::from_utf8_lossy(&buf[..n]).contains("OK"),
            "no IMAP over a failed handshake"
        );
    }
    running.finish().await;
    cleanup(&owner).await;
}

#[tokio::test]
async fn failed_starttls_handshake_ends_the_connection() {
    let (db, owner) = fixture("imap-starttls-garbage").await;
    let running = start(server(&db, "starttls")).await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    say(&mut socket, "a1 STARTTLS\r\n", "a1 ").await;
    socket
        .write_all(b"this is not a ClientHello\r\n")
        .await
        .unwrap();
    let rest = read_for(&mut socket, Duration::from_secs(3)).await;
    assert!(
        !String::from_utf8_lossy(&rest).contains("NOOP"),
        "no plaintext command processing"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), socket.read(&mut [0u8; 8]))
            .await
            .expect("closed")
            .unwrap_or(0),
        0
    );
    running.finish().await;
    cleanup(&owner).await;
}

#[tokio::test]
async fn connection_cap_queues_the_second_client_until_a_slot_frees() {
    // At the cap, acceptance waits and no greeting is sent.
    let (db, owner) = fixture("imap-conn-cap").await;
    let running = start(server(&db, "plain").with_max_connections(1)).await;
    let mut first = TcpStream::connect(running.addr).await.unwrap();
    say(&mut first, "", "* ").await;
    let mut second = TcpStream::connect(running.addr).await.unwrap();
    assert!(read_for(&mut second, Duration::from_millis(400))
        .await
        .is_empty());
    drop(first);
    let greeting = say(&mut second, "", "* ").await;
    assert!(greeting.contains("mailserver ready"));
    drop(second);
    running.finish().await;
    cleanup(&owner).await;
}

#[tokio::test]
async fn invalid_utf8_and_binary_lines_never_crash_a_session() {
    let (db, owner) = fixture("imap-binary").await;
    let running = start(server(&db, "plain")).await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    say(&mut socket, "", "* ").await;
    socket
        .write_all(b"\xff\xfe\x00 \xc3\x28\r\n")
        .await
        .unwrap();
    let reply = say(&mut socket, "", "").await;
    assert_eq!(reply, "* BAD Invalid command\r\n");
    assert_eq!(
        say(&mut socket, "z NOOP\r\n", "z ").await,
        "z OK NOOP completed\r\n"
    );
    drop(socket);
    running.finish().await;
    cleanup(&owner).await;
}

/// A disconnect in IDLE releases the listener's connection permit (#449).
#[tokio::test]
async fn disconnect_during_idle_frees_the_connection_slot() {
    let (db, owner) = fixture("imap-idle-disconnect-slot").await;
    let running = start(server(&db, "plain").with_max_connections(1)).await;
    let addr = running.addr;
    // The client steps run in a task so a failing assertion still reaches the cleanup below.
    let client = tokio::spawn(async move {
        let mut first = TcpStream::connect(addr).await.unwrap();
        say(&mut first, "", "* ").await;
        say(&mut first, LOGIN, "l1 ").await;
        let idling = say(&mut first, "i1 IDLE\r\n", "+").await;
        assert_eq!(idling, "+ idling\r\n");
        drop(first);
        let mut second = TcpStream::connect(addr).await.unwrap();
        let greeting = tokio::time::timeout(Duration::from_secs(3), say(&mut second, "", "* "))
            .await
            .expect("the slot of a client that disconnected during IDLE must be freed");
        assert!(greeting.contains("mailserver ready"));
    });
    let outcome = client.await;
    running.finish().await;
    cleanup(&owner).await;
    outcome.expect("IDLE slot test");
}

/// Wave 1.8c (#546c, V287 `FORCE RLS` on `tags`): IMAP `LIST`, `STATUS`, and `SELECT`
/// must expose and select a tag belonging to a secondary owned mailbox under `setjoin_app`,
/// and rebind the session's `MailboxPrincipal` to that secondary mailbox for subsequent reads.
#[tokio::test]
async fn list_and_select_secondary_owned_mailbox_under_force_rls() {
    let (db, owner) = fixture("imap-secondary-mailbox-rls").await;
    // Seed a secondary personal mailbox owned by the primary test user (`alice@imap1.test`)
    // plus an exposed tag (`SecondaryBox`) on that secondary mailbox.
    let row = owner
        .query_one(
            "SELECT u.id, u.domain_id FROM users u WHERE u.email = 'alice@imap1.test' LIMIT 1",
            &[],
        )
        .await
        .unwrap();
    let uid: i64 = row.get(0);
    let dom: i64 = row.get(1);
    let sec_mb: i64 = owner
        .query_one(
            "INSERT INTO mailboxes (user_id, domain_id, email, display_name, type, is_primary) \
             VALUES ($1, $2, 'alice-secondary@imap1.test', 'Alice Secondary', 'personal', FALSE) \
             RETURNING id",
            &[&uid, &dom],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO tags (mailbox_id, name, tag_type, sort_order, imap_expose) \
             VALUES ($1, 'SecondaryBox', 'user', -100, TRUE)",
            &[&sec_mb],
        )
        .await
        .unwrap();

    owner
        .execute(
            "INSERT INTO tags(mailbox_id,parent_id,name,imap_uid_validity)
         SELECT $1,id,'Review',8181 FROM tags WHERE mailbox_id=$1 AND name='SecondaryBox'",
            &[&sec_mb],
        )
        .await
        .unwrap();
    let running = start(server(&db, "plain")).await;
    let addr = running.addr;
    let client = tokio::spawn(async move {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        say(&mut socket, "", "* ").await;
        let login = say(&mut socket, LOGIN, "l1 ").await;
        assert!(login.contains("l1 OK"), "login failed: {login}");

        let list = say(&mut socket, "a2 LIST \"\" \"*\"\r\n", "a2 ").await;
        assert!(
            list.contains("\"SecondaryBox/Review\""),
            "LIST must include exposed tag on secondary owned mailbox under V287 FORCE RLS: {list}"
        );

        let status = say(
            &mut socket,
            "a3 STATUS SecondaryBox/Review (MESSAGES UNSEEN)\r\n",
            "a3 ",
        )
        .await;
        assert!(
            status.contains("a3 OK"),
            "STATUS on secondary owned mailbox failed: {status}"
        );

        // APPEND to the secondary owned mailbox BEFORE SELECT resolves via UserPrincipal
        // and mints a destination MailboxPrincipal for the secondary mailbox.
        let literal = "From: alice@imap1.test\r\nSubject: Secondary\r\n\r\nhello secondary\r\n";
        let cont = say(
            &mut socket,
            &format!("a3b APPEND SecondaryBox/Review {{{}}}\r\n", literal.len()),
            "+ ",
        )
        .await;
        assert!(
            cont.contains("+ Ready"),
            "APPEND continuation failed: {cont}"
        );
        let appended = say(&mut socket, &format!("{literal}\r\n"), "a3b ").await;
        assert!(
            appended.contains("a3b OK [APPENDUID"),
            "APPEND to secondary owned mailbox before SELECT failed: {appended}"
        );

        let select = say(&mut socket, "a4 SELECT SecondaryBox/Review\r\n", "a4 ").await;
        assert!(
            select.contains("a4 OK")
                && select.contains("* 1 EXISTS\r\n")
                && select.contains("[UIDVALIDITY 8181]"),
            "SELECT on secondary owned mailbox failed: {select}"
        );

        // Subsequent mailbox-scoped command (SEARCH ALL) runs under the rebound
        // secondary MailboxPrincipal without RLS failure and sees the appended message.
        let search = say(&mut socket, "a5 SEARCH ALL\r\n", "a5 ").await;
        assert_eq!(search, "* SEARCH 1\r\na5 OK SEARCH completed\r\n");

        let status = say(
            &mut socket,
            "p STATUS Project (UIDVALIDITY MESSAGES)\r\n",
            "p ",
        )
        .await;
        assert_eq!(
            status,
            "* STATUS \"Project\" (UIDVALIDITY 4444 MESSAGES 0)\r\np OK STATUS completed\r\n"
        );
        let scoped = say(&mut socket, "c COPY 1 Project\r\n", "c ").await;
        assert_eq!(scoped, "c OK COPY completed\r\n");
        let search = say(&mut socket, "u UID SEARCH ALL\r\n", "u ").await;
        assert_eq!(search, "* SEARCH 2\r\nu OK SEARCH completed\r\n");
        let primary = say(&mut socket, "r SELECT Project\r\n", "r ").await;
        assert!(
            primary.contains("* 0 EXISTS\r\n") && primary.contains("[UIDVALIDITY 4444]"),
            "{primary}"
        );
        assert_eq!(
            say(&mut socket, "w CREATE PrimaryOnly\r\n", "w ").await,
            "w OK CREATE completed\r\n"
        );
        let secondary = say(&mut socket, "e EXAMINE SecondaryBox/Review\r\n", "e ").await;
        assert!(secondary.contains("e OK") && secondary.contains("[UIDVALIDITY 8181]"));
        assert_eq!(
            say(&mut socket, "v UNSELECT\r\n", "v ").await,
            "* OK [CLOSED] Previous mailbox closed\r\nv OK UNSELECT completed\r\n"
        );
        assert_eq!(
            say(&mut socket, "x DELETE PrimaryOnly\r\n", "x ").await,
            "x OK DELETE completed\r\n"
        );
        let _ = say(&mut socket, "a6 LOGOUT\r\n", "a6 ").await;
    });
    let outcome = client.await;
    running.finish().await;
    let _ = owner
        .execute(
            "DELETE FROM mailbox_lifecycle WHERE mailbox_id = $1",
            &[&sec_mb],
        )
        .await;
    let _ = owner
        .execute("DELETE FROM message_tags WHERE mailbox_id = $1", &[&sec_mb])
        .await;
    let _ = owner
        .execute("DELETE FROM messages WHERE mailbox_id = $1", &[&sec_mb])
        .await;
    let _ = owner
        .execute("DELETE FROM mailboxes WHERE id = $1", &[&sec_mb])
        .await;
    cleanup(&owner).await;
    outcome.expect("secondary owned mailbox IMAP test");
}

/// Wave 5A (#224): verifies IMAP4rev1 capability advertisement, RFC-valid empty
/// base64 AUTHENTICATE continuation (`+ \r\n`), LOGIN with repeated spaces in
/// password, oversized AUTHENTICATE continuation line closing the socket without
/// executing trailing bytes, `SELECT ""` never matching an empty `imap_name`,
/// and `auth_event_log` recording bare IP `127.0.0.1` for bcrypt login/failure
/// with zero spurious `login_failed/app_password` rows.
#[tokio::test]
async fn wave5_imap_listener_fixes_audit_caps_auth_spaces_and_empty_select() {
    let (db, owner) = fixture("imap-wave5-224").await;
    // Give alice's Inbox an empty imap_name to verify SELECT "" cannot match it.
    owner
        .execute(
            "UPDATE tags SET imap_name = '' WHERE mailbox_id = 9343021 AND name = 'Project'",
            &[],
        )
        .await
        .unwrap();
    let running = start(server(&db, "plain")).await;
    let addr = running.addr;
    let client = tokio::spawn(async move {
        // 1. Greeting advertises IMAP4rev1 + IMAP4rev2.
        let mut s = TcpStream::connect(addr).await.unwrap();
        let greeting = say(&mut s, "", "* ").await;
        assert!(
            greeting.contains("IMAP4rev1 IMAP4rev2"),
            "missing IMAP4rev1 in greeting: {greeting}"
        );
        // 2. Quoted LOGIN password with repeated spaces succeeds.
        let login = say(
            &mut s,
            "a1 LOGIN \"jack@imap1.test\" \"IMAP1 spaced  password\"\r\n",
            "a1 ",
        )
        .await;
        assert!(
            login.contains("a1 OK [CAPABILITY IMAP4rev1 IMAP4rev2"),
            "repeated-space LOGIN must succeed: {login}"
        );
        // 3. SELECT "" must NOT match a tag with empty imap_name.
        let sel_empty = say(&mut s, "a2 SELECT \"\"\r\n", "a2 ").await;
        assert_eq!(sel_empty, "a2 NO No such mailbox\r\n");
        let _ = say(&mut s, "a3 LOGOUT\r\n", "a3 ").await;
        drop(s);

        // 4. AUTHENTICATE PLAIN sends `+ \r\n` (valid empty base64).
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        say(&mut s2, "", "* ").await;
        s2.write_all(b"b1 AUTHENTICATE PLAIN\r\n").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(3), s2.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            &buf[..n],
            b"+ \r\n",
            "AUTHENTICATE continuation must be '+ \\r\\n'"
        );
        // Wrong password -> writes login_failed/bcrypt with bare IP.
        let bad = say(&mut s2, "AGFsaWNlQGltYXAxLnRlc3QAd3Jvbmc=\r\n", "b1 ").await;
        assert_eq!(bad, "b1 NO Authentication failed\r\n");
        drop(s2);

        // 5. Oversized (>64 KiB) AUTHENTICATE continuation line returns BAD and closes socket.
        let mut s3 = TcpStream::connect(addr).await.unwrap();
        say(&mut s3, "", "* ").await;
        s3.write_all(b"c1 AUTHENTICATE PLAIN\r\n").await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(3), s3.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"+ \r\n");
        let mut huge = vec![b'A'; 66_000];
        huge.extend_from_slice(b"\r\nz1 NOOP\r\n");
        let _ = s3.write_all(&huge).await;
        let rest = read_for(&mut s3, Duration::from_millis(500)).await;
        let rest_str = String::from_utf8_lossy(&rest);
        assert_eq!(
            rest_str, "c1 BAD Continuation line too long\r\n",
            "oversized continuation must reply BAD and never execute trailing z1 NOOP: {rest_str:?}"
        );
        let mut one = [0u8; 1];
        let eof = tokio::time::timeout(Duration::from_secs(2), s3.read(&mut one))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(eof, 0, "socket must be closed after oversized continuation");
    });
    let outcome = client.await;
    running.finish().await;
    let evs = events(&owner).await;
    cleanup(&owner).await;
    outcome.expect("wave5 #224 client");
    assert_eq!(
        evs,
        vec![
            serde_json::json!({
                "user": 9343019,
                "event": "login",
                "provider": "bcrypt",
                "email": "jack@imap1.test",
                "ip": "127.0.0.1"
            }),
            serde_json::json!({
                "user": null,
                "event": "login_failed",
                "provider": "bcrypt",
                "email": "alice@imap1.test",
                "ip": "127.0.0.1"
            }),
        ],
        "expected bare-IP bcrypt audit rows and zero spurious app_password failures"
    );
}

#[tokio::test]
async fn search_response_mode_is_connection_scoped() {
    let db = setjoin_conformance::harness::Db::for_case("imap-search-mode")
        .expect("disposable PostgreSQL");
    serial().await;
    let owner = db.connect().await.unwrap();
    let cleanup = include_str!("../oracle/messages-cleanup.sql");
    for sql in [cleanup, include_str!("../oracle/messages-seed.sql")] {
        owner.batch_execute(sql).await.unwrap();
    }
    let running = start(server(&db, "plain")).await;
    let addr = running.addr;
    let client = tokio::spawn(async move {
        const LOGIN_ALICE: &str = "l LOGIN alice@imap2.test imap2-app-token-alice\r\n";
        let mut first = peer::Peer::connect(addr, "plain").await;
        first.send("p ENABLE IMAP4rev2 QRESYNC\r\n").await;
        first
            .expect("preauth", "p NO Authentication required")
            .await;
        first.send(LOGIN_ALICE).await;
        first.expect("login", &peer::login("l")).await;
        first.send("u ENABLE UNKNOWN ESEARCH\r\n").await;
        first.expect("unsupported", "u OK ENABLE completed").await;
        first.send("b ENABLE IMAP4rev2 (bad)\r\n").await;
        first
            .expect("invalid", "b BAD Invalid ENABLE capabilities")
            .await;
        first.send("s SELECT Inbox\r\n").await;
        first
            .expect_all("select", peer::selected("s", false, 6, 1111, 21))
            .await;
        // Explicit RETURN applies to this command only, even in a pipeline.
        first
            .send("a UID SEARCH RETURN () UNSEEN\r\nb UID SEARCH UNSEEN\r\n")
            .await;
        first
            .expect("explicit", "* ESEARCH (TAG \"a\") UID ALL 5,12,14,20")
            .await;
        first.expect("explicit", "a OK SEARCH completed").await;
        first.expect("rev1", "* SEARCH 5 12 14 20").await;
        first.expect("rev1", "b OK SEARCH completed").await;
        first.send("n UID SEARCH RETURN (COUNT) NEW\r\n").await;
        first
            .expect("unseen but not recent", "* ESEARCH (TAG \"n\") UID COUNT 0")
            .await;
        first.expect("new", "n OK SEARCH completed").await;
        first.send("c UNSELECT\r\n").await;
        first.expect("unselect", peer::CLOSED).await;
        first.expect("unselect", "c OK UNSELECT completed").await;

        for caps in ["unknown imap4REV2 IMAP4rev2", "IMAP4rev2"] {
            first.send(format!("e ENABLE {caps}\r\n")).await;
            first.expect("negotiated once", "* ENABLED IMAP4rev2").await;
            first.expect("enable", "e OK ENABLE completed").await;
        }
        first.send("s SELECT Inbox\r\n").await;
        first
            .expect_all("select", peer::selected("s", false, 6, 1111, 21))
            .await;
        first.send("d UID SEARCH UNSEEN\r\n").await;
        first
            .expect("rev2", "* ESEARCH (TAG \"d\") UID ALL 5,12,14,20")
            .await;
        first.expect("rev2", "d OK SEARCH completed").await;
        first.send("r EXAMINE Project\r\n").await;
        first.expect("reselect", peer::CLOSED).await;
        first
            .expect_all("reselect", peer::selected("r", true, 2, 4444, 3))
            .await;
        first
            .send("f SEARCH UNSEEN\r\ng UID SEARCH SUBJECT Hello\r\n")
            .await;
        first
            .expect("new folder", "* ESEARCH (TAG \"f\") ALL 1")
            .await;
        first.expect("new folder", "f OK SEARCH completed").await;
        first.expect("empty", "* ESEARCH (TAG \"g\") UID").await;
        first.expect("empty", "g OK SEARCH completed").await;
        first.send("z LOGOUT\r\n").await;
        first.expect("logout", "* BYE Logging out").await;
        first.expect("logout", "z OK LOGOUT completed").await;
        first.eof("logout").await;

        let mut second = peer::Peer::connect(addr, "plain").await;
        second.send(LOGIN_ALICE).await;
        second.expect("login", &peer::login("l")).await;
        second.send("s SELECT Inbox\r\n").await;
        second
            .expect_all("select", peer::selected("s", false, 6, 1111, 21))
            .await;
        second.send("a SEARCH UNSEEN\r\n").await;
        second.expect("new session", "* SEARCH 2 4 5 6").await;
        second.expect("new session", "a OK SEARCH completed").await;
    });
    let outcome = client.await;
    running.finish().await;
    owner.batch_execute(cleanup).await.unwrap();
    outcome.expect("search negotiation");
}

#[tokio::test]
async fn fetch_envelope_encoding_is_connection_scoped() {
    use futures_util::FutureExt;
    use std::panic::AssertUnwindSafe;

    async fn select(client: &mut peer::Peer) {
        client.send("s SELECT Inbox\r\n").await;
        client
            .expect_all("select", peer::selected("s", false, 6, 1111, 21))
            .await;
    }

    async fn connect(addr: std::net::SocketAddr) -> peer::Peer {
        let mut client = peer::Peer::connect(addr, "plain").await;
        client
            .send("l LOGIN alice@imap2.test imap2-app-token-alice\r\n")
            .await;
        client.expect("login", &peer::login("l")).await;
        select(&mut client).await;
        client
    }

    async fn fetch(client: &mut peer::Peer, [subject, to, cc]: [&str; 3]) {
        // RFC 3501 §§4.3 and 9, RFC 9051 QUOTED-CHAR, env-to and env-cc.
        // Each list contains adjacent tuples, with SP only between fields.
        let from = r#"((NIL NIL "bob" "example.org"))"#;
        let envelope = format!(
            "ENVELOPE (\"Tue, 04 Mar 2025 10:20:30 +0000\" \"{subject}\" {from} {from} {from} \
             ((\"{to}\" NIL \"zoe\" \"to.test\")(NIL NIL \"legacy\" \"to.test\")) \
             ((NIL NIL \"copy\" \"cc.test\")(\"{cc}\" NIL \"li\" \"cc.test\")) \
             NIL NIL \"<mid-3@imap2.test>\")"
        );
        client
            .send("f FETCH 1 ENVELOPE\r\nu UID FETCH 3 ENVELOPE\r\n")
            .await;
        client
            .expect("FETCH", &format!("* 1 FETCH ({envelope})"))
            .await;
        client.expect("FETCH", "f OK FETCH completed").await;
        client
            .expect("UID FETCH", &format!("* 1 FETCH (UID 3 {envelope})"))
            .await;
        client.expect("UID FETCH", "u OK FETCH completed").await;
    }

    let db = setjoin_conformance::harness::Db::for_case("imap-fetch-envelope")
        .expect("disposable PostgreSQL");
    serial().await;
    let owner = db.connect().await.unwrap();
    let cleanup = include_str!("../oracle/messages-cleanup.sql");
    let running = start(server(&db, "plain")).await;
    let result = AssertUnwindSafe(async {
        for sql in [cleanup, include_str!("../oracle/messages-seed.sql")] {
            owner.batch_execute(sql).await.unwrap();
        }
        // Use SMTP's decoded projection of an all-ASCII message. The expected
        // RFC 2047 B words below are independent of these Q-encoded inputs.
        const HEADERS: &[u8] = b"Subject: =?UTF-8?Q?Caf=C3=A9?=\r\n\
            To: =?UTF-8?Q?Zo=C3=AB?= <zoe@to.test>, legacy@to.test\r\n\
            Cc: copy@cc.test, =?UTF-8?Q?Li=2C_=E6=98=8E?= <li@cc.test>\r\n\r\n";
        let subject =
            String::from_utf8(setjoin_mime::checked_header(HEADERS, "Subject").unwrap()).unwrap();
        let recipients =
            |field| setjoin_mime::parse_address_list(&setjoin_mime::header_value(HEADERS, field));
        let updated = owner
            .execute(
                "UPDATE messages SET subject = $1, to_addrs = $2::text::jsonb,
                        cc_addrs = $3::text::jsonb
                  WHERE id = 9344101 AND mailbox_id = 9344021",
                &[&subject, &recipients("To"), &recipients("Cc")],
            )
            .await
            .unwrap();
        assert_eq!(updated, 1);
        let rev1 = [
            "=?UTF-8?B?Q2Fmw6k=?=",
            "=?UTF-8?B?Wm/Dqw==?=",
            "=?UTF-8?B?TGksIOaYjg==?=",
        ];
        let rev2 = ["Café", "Zoë", "Li, 明"];
        let mut first = connect(running.addr).await;
        fetch(&mut first, rev1).await;
        first.send("c UNSELECT\r\n").await;
        first.expect("unselect", peer::CLOSED).await;
        first.expect("unselect", "c OK UNSELECT completed").await;
        first.send("e ENABLE IMAP4rev2\r\n").await;
        first.expect("enabled", "* ENABLED IMAP4rev2").await;
        first.expect("enable", "e OK ENABLE completed").await;
        select(&mut first).await;
        fetch(&mut first, rev2).await;

        let mut other = connect(running.addr).await;
        fetch(&mut other, rev1).await;
        fetch(&mut first, rev2).await;
        first.send("z LOGOUT\r\n").await;
        first.expect("logout", "* BYE Logging out").await;
        first.expect("logout", "z OK LOGOUT completed").await;
        first.eof("logout").await;
        let mut reconnected = connect(running.addr).await;
        fetch(&mut reconnected, rev1).await;
    })
    .catch_unwind()
    .await;
    running.finish().await;
    owner.batch_execute(cleanup).await.unwrap();
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
}

/// Wave 5A (#227): verifies FETCH item filtering + BODY.PEEK[] / BODY[TEXT] /
/// RFC822 / non-PEEK \Seen marking + zero trailing space, real mailbox sequence
/// numbers in non-UID SEARCH (including SEARCH DELETED), boolean/date/size/UID/
/// CHARSET/paren SEARCH + ILIKE wildcard escaping + mailbox-scoped KEYWORD,
/// unknown SEARCH key & STORE operator BAD rejection, and NULL subject/imap_uid
/// resilience.
#[tokio::test]
async fn wave5_imap_fetch_body_search_seq_null_and_store_fixes() {
    let db = setjoin_conformance::harness::Db::for_case("imap-wave5-227")
        .expect("disposable PostgreSQL");
    serial().await;
    let owner = db.connect().await.unwrap();
    for sql in [
        include_str!("../oracle/messages-cleanup.sql"),
        include_str!("../oracle/messages-seed.sql"),
    ] {
        owner.batch_execute(sql).await.unwrap();
    }
    // Insert a NULL subject row (UID 8) and a NULL imap_uid row into Alice's Inbox.
    owner
        .batch_execute(
            "INSERT INTO messages(id,mailbox_id,folder_id,message_id,subject,from_addr,to_addrs,cc_addrs,
              body_text,size_bytes,is_read,thread_id,imap_uid,raw_ref,received_at) VALUES
             (9344103,9344021,0,'<mid-8@imap2.test>',NULL,'dave@example.com','[\"alice@imap2.test\"]','[]',
              'null subject body',300,false,'t3',8,'blob/3','2025-03-06 12:22:32+00'),
             (9344104,9344021,0,'<mid-nulluid@imap2.test>','null uid row','erin@example.com','[\"alice@imap2.test\"]','[]',
              'null uid body',300,false,'t4',NULL,'blob/4','2025-03-07 13:23:33+00');
             INSERT INTO message_tags(message_id,received_at,tag_id,is_primary,imap_uid)
             SELECT m.id,m.received_at,t.id,TRUE,m.imap_uid FROM messages m
               JOIN tags t ON t.mailbox_id=m.mailbox_id AND t.name='Inbox'
              WHERE m.id IN (9344103,9344104);
             UPDATE message_tags SET imap_uid = NULL WHERE message_id = 9344104;",
        )
        .await
        .unwrap();
    let running = start(server(&db, "plain")).await;
    let addr = running.addr;
    let client = tokio::spawn(async move {
        let mut s = TcpStream::connect(addr).await.unwrap();
        say(&mut s, "", "* ").await;
        say(
            &mut s,
            "l1 LOGIN \"alice@imap2.test\" \"imap2-app-token-alice\"\r\n",
            "l1 ",
        )
        .await;
        say(&mut s, "s1 SELECT Inbox\r\n", "s1 ").await;
        // Sequence order by UID NULLS LAST:
        // 1: uid=3 (Seen, 1200B, Hello)
        // 2: uid=5 (Unseen, Flagged, 2500B, needle in the body)
        // 3: uid=8 (Unseen, NULL subject, 300B)
        // 4: uid=11 (Seen, 77B)
        // 5: uid=12 (Deleted, Answered, 900B)
        // 6: uid=14 (Unseen, Draft, 4096B, 50% off_and)
        // 7: uid=20 (Unseen, 10B)
        // 8: uid=NULL (Unseen, 300B)

        // A malformed range must not clear the first message's flags.
        for request in [
            "x UID STORE 3,4294967296 FLAGS ()\r\n",
            "x STORE 1:02 FLAGS ()\r\n",
        ] {
            assert_eq!(
                say(&mut s, request, "x ").await,
                "x BAD Invalid sequence number\r\n"
            );
        }
        for (request, reason) in [
            ("UID STORE 3 FLAG\u{17f} ()", "Unknown STORE operator"),
            ("STORE 1 -FLAGS (\\\u{17f}een)", "Unsupported flag"),
            ("UID STORE\u{a0}3 FLAGS ()", "Unknown UID command"),
            ("STORE 1\tFLAGS ()", "Invalid STORE arguments"),
            ("UID STORE 3 FLAGS ( )", "Invalid flag list"),
            (
                "UID SEARCH RETURN (COUNT)MODSEQ 1",
                "Invalid SEARCH separator",
            ),
        ] {
            let wire = format!("x {request}\r\n");
            assert_eq!(
                say(&mut s, &wire, "x ").await,
                format!("x BAD {reason}\r\n")
            );
        }
        // 1. FETCH honors requested items only and has no trailing space before CRLF.
        let f_flags = say(&mut s, "f1 FETCH 1 (FLAGS)\r\n", "f1 ").await;
        assert_eq!(
            f_flags,
            "* 1 FETCH (FLAGS (\\Seen))\r\nf1 OK FETCH completed\r\n"
        );
        assert!(!f_flags.contains(" \r\n"));

        for request in [
            "x FETCH 2 BODY[ ]\r\n",
            "x UID FETCH 5 (BODY[] BODY.PEEK[TEXT ])\r\n",
        ] {
            assert_eq!(
                say(&mut s, request, "x ").await,
                "x BAD Unsupported BODY section\r\n"
            );
        }
        assert_eq!(
            say(&mut s, "x FETCH 2 FLAGS\r\n", "x ").await,
            "* 2 FETCH (FLAGS (\\Flagged))\r\nx OK FETCH completed\r\n"
        );

        // 2. FETCH BODY.PEEK[TEXT] downloads body WITHOUT marking \Seen.
        let f_peek = say(&mut s, "f2 FETCH 2 (BODY.PEEK[TEXT])\r\n", "f2 ").await;
        assert!(
            f_peek.contains("* 2 FETCH (BODY[TEXT] {18}\r\nneedle in the body)\r\n"),
            "BODY.PEEK[TEXT] mismatch: {f_peek:?}"
        );
        let f_still_unseen = say(&mut s, "f2b FETCH 2 (FLAGS)\r\n", "f2b ").await;
        assert!(
            !f_still_unseen.contains("\\Seen"),
            "BODY.PEEK must not mark \\Seen: {f_still_unseen}"
        );

        // 3. FETCH BODY[] downloads full RFC 5322 message AND marks \Seen!
        let f_body = say(&mut s, "f3 FETCH 2 (BODY[])\r\n", "f3 ").await;
        assert!(
            f_body.contains("Subject: Quote \"me\" \\ slash\r\n")
                && f_body.contains("\r\n\r\nneedle in the body")
                && f_body.contains("FLAGS (\\Seen \\Flagged)"),
            "BODY[] must return full RFC 5322 message and mark \\Seen: {f_body:?}"
        );

        // 4. FETCH on NULL subject and NULL imap_uid rows succeeds cleanly, and
        //    UID FETCH 1:* / UID FETCH * still match all valid UIDs (skipping NULL UID).
        let f_null = say(&mut s, "f4 FETCH 3,8 (UID ENVELOPE)\r\n", "f4 ").await;
        assert!(
            f_null.contains("* 3 FETCH (UID 8 ENVELOPE (")
                && f_null.contains("* 8 FETCH (UID 0 ENVELOPE (")
                && f_null.contains("f4 OK FETCH completed"),
            "NULL subject/UID rows must not fail FETCH: {f_null}"
        );
        let f_uid_all = say(&mut s, "f4b UID FETCH 1:* (UID)\r\n", "f4b ").await;
        assert!(
            f_uid_all.contains("* 1 FETCH (UID 3)\r\n")
                && f_uid_all.contains("* 7 FETCH (UID 20)\r\n")
                && !f_uid_all.contains("UID 0")
                && f_uid_all.ends_with("f4b OK FETCH completed\r\n"),
            "UID FETCH 1:* must include all non-NULL UIDs and skip NULL UID: {f_uid_all:?}"
        );
        let f_uid_star = say(&mut s, "f4c UID FETCH * (UID)\r\n", "f4c ").await;
        assert_eq!(
            f_uid_star, "* 7 FETCH (UID 20)\r\nf4c OK FETCH completed\r\n",
            "UID FETCH * must match highest non-NULL UID (20)"
        );

        // 5. Non-UID SEARCH returns real mailbox sequence numbers (1,2,4 are Seen now; 5 is Deleted),
        //    and RETURN (COUNT) / RETURN (MIN MAX) honor RFC 4731 options.
        let srch_seen = say(&mut s, "q1 SEARCH SEEN\r\n", "q1 ").await;
        assert_eq!(srch_seen, "* SEARCH 1 2 4\r\nq1 OK SEARCH completed\r\n");
        let srch_cnt = say(&mut s, "q1b SEARCH RETURN (COUNT) SEEN\r\n", "q1b ").await;
        assert_eq!(
            srch_cnt,
            "* ESEARCH (TAG \"q1b\") COUNT 3\r\nq1b OK SEARCH completed\r\n"
        );
        let srch_mm = say(&mut s, "q1c SEARCH RETURN (MIN MAX) SEEN\r\n", "q1c ").await;
        assert_eq!(
            srch_mm,
            "* ESEARCH (TAG \"q1c\") MIN 1 MAX 4\r\nq1c OK SEARCH completed\r\n"
        );
        let srch_zero = say(
            &mut s,
            "q1d SEARCH RETURN (COUNT) FROM nobody-matches-xyz\r\n",
            "q1d ",
        )
        .await;
        assert_eq!(
            srch_zero,
            "* ESEARCH (TAG \"q1d\") COUNT 0\r\nq1d OK SEARCH completed\r\n"
        );
        let srch_del = say(&mut s, "q2 SEARCH DELETED\r\n", "q2 ").await;
        assert_eq!(srch_del, "* SEARCH 5\r\nq2 OK SEARCH completed\r\n");

        // 6. NOT, OR, LARGER, SINCE, CHARSET, parens, and escaped ILIKE wildcards work.
        let srch_not = say(&mut s, "q3 SEARCH NOT SEEN\r\n", "q3 ").await;
        assert_eq!(srch_not, "* SEARCH 3 5 6 7 8\r\nq3 OK SEARCH completed\r\n");
        let srch_or = say(
            &mut s,
            "q4 SEARCH OR (LARGER 3000) (SINCE 11-Mar-2025)\r\n",
            "q4 ",
        )
        .await;
        assert_eq!(srch_or, "* SEARCH 6 7\r\nq4 OK SEARCH completed\r\n");
        let srch_esc1 = say(&mut s, "q5 SEARCH FROM e%\r\n", "q5 ").await;
        assert_eq!(srch_esc1, "* SEARCH\r\nq5 OK SEARCH completed\r\n");
        let srch_esc2 = say(&mut s, "q6 SEARCH FROM _ob\r\n", "q6 ").await;
        assert_eq!(srch_esc2, "* SEARCH\r\nq6 OK SEARCH completed\r\n");
        let srch_lit_pct = say(&mut s, "q7 SEARCH BODY 50%\r\n", "q7 ").await;
        assert_eq!(srch_lit_pct, "* SEARCH 6\r\nq7 OK SEARCH completed\r\n");

        // 7. Unknown SEARCH key and unknown STORE operator return BAD.
        let bad_srch = say(&mut s, "q8 SEARCH UNKNOWNKEY\r\n", "q8 ").await;
        assert!(bad_srch.starts_with("q8 BAD "), "{bad_srch}");
        let bad_store = say(&mut s, "t1 STORE 1 BOGUSOP (\\Seen)\r\n", "t1 ").await;
        assert!(bad_store.starts_with("t1 BAD "), "{bad_store}");

        // A malformed set must fail as a unit. Acting on only the valid
        // elements would mark an unintended subset of messages deleted.
        for (tag, command, reason) in [
            (
                "v1",
                r"STORE 1,x,2 +FLAGS (\Deleted)",
                "Invalid sequence number",
            ),
            ("v2", "FETCH +2 (UID)", "Invalid sequence number"),
            ("v3", "UID FETCH 3(UID)", "Invalid sequence number"),
            ("v4", r"STORE 2 +FLAGS (\Seen", "Invalid flag list"),
            ("v4b", r"STORE 2 +FLAGS \Deleted)", "Invalid flag list"),
            ("v4c", r"STORE 2 +FLAGS ((\Deleted))", "Invalid flag list"),
            (
                "v5",
                r"STORE 2 FLAGS (\Unknown $custom)",
                "Unsupported flag",
            ),
        ] {
            assert_eq!(
                say(&mut s, &format!("{tag} {command}\r\n"), &format!("{tag} ")).await,
                format!("{tag} BAD {reason}\r\n")
            );
        }
        assert_eq!(
            say(&mut s, "v6 FETCH 2 (FLAGS)\r\n", "v6 ").await,
            "* 2 FETCH (FLAGS (\\Seen \\Flagged))\r\nv6 OK FETCH completed\r\n"
        );

        // 8. STORE still succeeds even with a NULL imap_uid row in the mailbox.
        let ok_store = say(&mut s, "t2 STORE 1 +FLAGS (\\Flagged)\r\n", "t2 ").await;
        assert!(
            ok_store.contains("* 1 FETCH (UID 3 FLAGS (\\Seen \\Flagged))")
                && ok_store.contains("t2 OK STORE completed"),
            "{ok_store}"
        );
        // Sequence 8 has no UID. Its newer MODSEQ belongs only to SEARCH.
        assert_eq!(
            say(&mut s, "m1 ENABLE CONDSTORE\r\n", "m1 ").await,
            "* ENABLED CONDSTORE\r\nm1 OK ENABLE completed\r\n"
        );
        let before = say(&mut s, "m2 UID SEARCH 1,8 MODSEQ 1\r\n", "m2 ").await;
        assert!(before.starts_with("* SEARCH 3 (MODSEQ "), "{before}");
        assert_eq!(
            say(&mut s, "m3 STORE 8 +FLAGS.SILENT (\\Seen)\r\n", "m3 ").await,
            "m3 OK STORE completed\r\n"
        );
        let ordinary = say(&mut s, "m4 SEARCH 1,8 MODSEQ 1\r\n", "m4 ").await;
        assert!(ordinary.starts_with("* SEARCH 1 8 (MODSEQ "), "{ordinary}");
        let modseq = |reply: &str| {
            reply
                .split_once("(MODSEQ ")
                .and_then(|(_, tail)| tail.split_once(')'))
                .and_then(|(value, _)| value.parse::<i64>().ok())
                .unwrap()
        };
        assert!(modseq(&ordinary) > modseq(&before));
        for (options, result, state) in [
            ("MIN", "MIN 1", modseq(&before)),
            ("MAX", "MAX 8", modseq(&ordinary)),
            ("MIN MAX", "MIN 1 MAX 8", modseq(&ordinary)),
            ("MIN COUNT", "MIN 1 COUNT 2", modseq(&ordinary)),
        ] {
            let request = format!("m5 SEARCH RETURN ({options}) 1,8 MODSEQ 1\r\n");
            assert_eq!(
                say(&mut s, &request, "m5 ").await,
                format!(
                    "* ESEARCH (TAG \"m5\") {result} MODSEQ {state}\r\nm5 OK SEARCH completed\r\n"
                )
            );
        }
        assert_eq!(
            say(&mut s, "m2 UID SEARCH 1,8 MODSEQ 1\r\n", "m2 ").await,
            before
        );
        // A missing UID would leave VANISHED incomplete. Roll back both
        // removals, including the previously marked message with UID 12.
        assert_eq!(
            say(&mut s, "p1 ENABLE QRESYNC\r\n", "p1 ").await,
            "* ENABLED QRESYNC CONDSTORE\r\np1 OK ENABLE completed\r\n"
        );
        assert_eq!(
            say(&mut s, "p2 STORE 8 +FLAGS.SILENT (\\Deleted)\r\n", "p2 ").await,
            "p2 OK STORE completed\r\n"
        );
        assert_eq!(
            say(&mut s, "p3 EXPUNGE\r\n", "p3 ").await,
            "p3 NO Server error\r\n"
        );
        assert_eq!(
            say(&mut s, "p4 SEARCH DELETED\r\n", "p4 ").await,
            "* SEARCH 5 8\r\np4 OK SEARCH completed\r\n"
        );
        let _ = say(&mut s, "z9 LOGOUT\r\n", "z9 ").await;
    });
    let outcome = client.await;
    running.finish().await;
    owner
        .batch_execute(include_str!("../oracle/messages-cleanup.sql"))
        .await
        .unwrap();
    outcome.expect("wave5 #227 client");
}

#[path = "idle_reselect.rs"]
mod idle_reselect;
#[path = "mailbox_paths.rs"]
mod mailbox_paths;

/// Wave 5A (#231): verifies LIST completes with all folders when parent_id is
/// NULL (with hierarchy + special-use flags), CLOSE after EXAMINE does NOT
/// expunge \Deleted rows while read-write CLOSE expunges and writes `imap_close`
/// audit, APPEND scopes raw_ref/thread_id per mailbox+tag without cross-mailbox
/// collisions, and malformed APPEND shapes reply BAD without dropping the socket.
#[tokio::test]
async fn wave5_imap_session_list_close_append_and_unselect_fixes() {
    let db = setjoin_conformance::harness::Db::for_case("imap-wave5-231")
        .expect("disposable PostgreSQL");
    serial().await;
    let owner = db.connect().await.unwrap();
    for sql in [
        include_str!("../oracle/session-cleanup.sql"),
        include_str!("../oracle/session-seed.sql"),
    ] {
        owner.batch_execute(sql).await.unwrap();
    }
    let running = start(server(&db, "plain")).await;
    let addr = running.addr;
    let client = tokio::spawn(async move {
        let mut s = TcpStream::connect(addr).await.unwrap();
        say(&mut s, "", "* ").await;
        say(
            &mut s,
            "l1 LOGIN \"alice@imap3.test\" \"imap3-app-token-alice\"\r\n",
            "l1 ",
        )
        .await;

        // 1. LIST succeeds with NULL parent_id and returns hierarchy + special-use flags.
        let list = say(&mut s, "c1 LIST \"\" \"*\"\r\n", "c1 ").await;
        assert!(
            list.contains("c1 OK LIST completed")
                && list.contains("* LIST (\\HasNoChildren \\Inbox) \"/\" \"Inbox\"\r\n")
                && list.contains("* LIST (\\HasChildren) \"/\" \"Project\"\r\n")
                && list.contains("* LIST (\\HasNoChildren) \"/\" \"Project/Sub\"\r\n")
                && list.contains("* LIST (\\HasNoChildren) \"/\" \"Label/Orphan\"\r\n"),
            "LIST output mismatch: {list}"
        );

        // STATUS is a projection. Unknown items cannot silently widen it.
        assert_eq!(
            say(&mut s,"c1a STATUS Inbox (UIDNEXT UIDVALIDITY MESSAGES UNSEEN)\r\n","c1a ").await,
            "* STATUS \"Inbox\" (UIDNEXT 21 UIDVALIDITY 1111 MESSAGES 6 UNSEEN 4)\r\nc1a OK STATUS completed\r\n"
        );
        assert_eq!(
            say(&mut s, "c1b STATUS Inbox (MESSAGES UNKNOWN)\r\n", "c1b ").await,
            "c1b BAD Unknown STATUS item\r\n"
        );

        // 2. EXAMINE + CLOSE must NOT expunge \Deleted message (UID 12).
        let ex = say(&mut s, "c2 EXAMINE Inbox\r\n", "c2 ").await;
        assert!(ex.contains("* 6 EXISTS"), "{ex}");
        let cl_ro = say(&mut s, "c3 CLOSE\r\n", "c3 ").await;
        assert!(cl_ro.contains("c3 OK CLOSE completed"), "{cl_ro}");
        let sel = say(&mut s, "c4 SELECT Inbox\r\n", "c4 ").await;
        assert!(
            sel.contains("* 6 EXISTS"),
            "CLOSE after EXAMINE must not expunge \\Deleted messages: {sel}"
        );

        // 3. Read-write CLOSE expunges \Deleted message (UID 12) and writes imap_close audit.
        let cl_rw = say(&mut s, "c5 CLOSE\r\n", "c5 ").await;
        assert!(cl_rw.contains("c5 OK CLOSE completed"), "{cl_rw}");
        let sel2 = say(&mut s, "c6 SELECT Inbox\r\n", "c6 ").await;
        assert!(
            sel2.contains("* 5 EXISTS"),
            "read-write CLOSE must expunge \\Deleted message: {sel2}"
        );

        // 4. Malformed APPEND shapes reply BAD and keep connection open.
        let bad1 = say(&mut s, "a1 APPEND 5}\r\n", "a1 ").await;
        assert!(bad1.starts_with("a1 BAD "), "{bad1}");
        let bad2 = say(&mut s, "a2 APPEND Inbox ) ( {3}\r\n", "a2 ").await;
        assert!(bad2.starts_with("a2 BAD "), "{bad2}");
        for marker in ["{+5}", "{00000000005}"] {
            let request = format!("x APPEND Inbox {marker}\r\n");
            assert_eq!(
                say(&mut s, &request, "x ").await,
                "x BAD Invalid literal size\r\n"
            );
        }
        // Connection is still alive!
        assert_eq!(
            say(&mut s, "a3 NOOP\r\n", "a3 ").await,
            "a3 OK NOOP completed\r\n"
        );

        // 5. APPEND into Alice's Dup folder (membership UID 2) gets mailbox+tag-scoped raw_ref/thread_id.
        let cont = say(&mut s, "a4 APPEND Dup (\\Seen) {5}\r\n", "+ ").await;
        assert!(cont.contains("+ Ready"), "{cont}");
        let app_a = say(&mut s, "hello\r\n", "a4 ").await;
        // Appending outside the selection must not reset its count.
        assert_eq!(app_a, "a4 OK [APPENDUID 7777 2] APPEND completed\r\n");
        let _ = say(&mut s, "a5 LOGOUT\r\n", "a5 ").await;
        drop(s);

        // Second mailbox (Bob) APPENDs to Inbox — must get distinct raw_ref/thread_id!
        let mut sb = TcpStream::connect(addr).await.unwrap();
        say(&mut sb, "", "* ").await;
        say(
            &mut sb,
            "b1 LOGIN \"bob@imap3.test\" \"imap3-app-token-bob\"\r\n",
            "b1 ",
        )
        .await;
        let selected = say(&mut sb, "b1s SELECT Inbox\r\n", "b1s ").await;
        assert!(selected.contains("* 1 EXISTS\r\n"));
        let cont_b = say(&mut sb, "b2 APPEND Inbox {5}\r\n", "+ ").await;
        assert!(cont_b.contains("+ Ready"), "{cont_b}");
        let app_b = say(&mut sb, "world\r\n", "b2 ").await;
        assert_eq!(
            app_b,
            "* 2 EXISTS\r\nb2 OK [APPENDUID 8888 3] APPEND completed\r\n"
        );
        let _ = say(&mut sb, "b3 LOGOUT\r\n", "b3 ").await;
    });
    let outcome = client.await;
    running.finish().await;
    let refs: Vec<(i64, String, String)> = owner
        .query(
            "SELECT mailbox_id, raw_ref, thread_id FROM messages \
             WHERE raw_ref LIKE 'append-%' AND mailbox_id IN (9345021, 9345022) \
             ORDER BY mailbox_id",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect();
    let close_audits: i64 = owner
        .query_one(
            "SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id = 9345021 AND action = 'imap_close'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .batch_execute(include_str!("../oracle/session-cleanup.sql"))
        .await
        .unwrap();
    outcome.expect("wave5 #231 client");
    assert_eq!(refs.len(), 2, "expected 2 appended messages: {refs:?}");
    assert_ne!(
        refs[0].1, refs[1].1,
        "APPEND raw_ref must not collide across mailboxes: {refs:?}"
    );
    assert!(refs[0].1.starts_with("append-9345021-"), "{refs:?}");
    assert!(refs[1].1.starts_with("append-9345022-"), "{refs:?}");
    assert_eq!(
        close_audits, 1,
        "read-write CLOSE must write imap_close audit row"
    );
}

#[tokio::test]
async fn command_text_requires_utf8_and_a_valid_tag() {
    let (db, owner) = fixture("imap-strict-text").await;
    let running = start(server(&db, "plain")).await;
    let mut peer = peer::Peer::connect(running.addr, "plain").await;
    for request in [
        &b"x1 NOOP \xff\r\n"[..],
        b"* NOOP\r\n",
        b"+ NOOP\r\n",
        b"\x01 NOOP\r\n",
        b"t\x01\x7f NOOP\r\n",
        "\u{e9}\u{200b} NOOP\r\n".as_bytes(),
    ] {
        peer.send(request).await;
        peer.expect("malformed text", "* BAD Invalid command").await;
    }
    peer.send(b"n NOOP extra\r\ns NAMESPACE extra\r\nx2 NOOP\r\n")
        .await;
    peer.expect("noop arguments", "n BAD Invalid arguments")
        .await;
    peer.expect("namespace arguments", "s BAD Invalid arguments")
        .await;
    peer.expect("recovery", "x2 OK NOOP completed").await;
    drop(peer);
    running.finish().await;
    cleanup(&owner).await;
}

#[tokio::test]
async fn sasl_rejects_invalid_utf8_and_noncanonical_padding_before_authentication() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let (db, owner) = fixture("imap-sasl-text").await;
    let running = start(server(&db, "tls")).await;
    let mut peer = peer::Peer::connect(running.addr, "tls").await;
    for (payload, err) in [
        (
            STANDARD.encode(b"\0alice@imap1.test\0\xff"),
            "BAD Invalid PLAIN credentials",
        ),
        ("AB==".into(), "BAD Invalid base64"),
    ] {
        peer.send("x AUTHENTICATE PLAIN\r\n").await;
        peer.expect("challenge", "+ ").await;
        peer.send(format!("{payload}\r\n")).await;
        peer.expect("invalid PLAIN", &format!("x {err}")).await;
    }
    peer.send("y SELECT Inbox\r\n").await;
    peer.expect("still anonymous", "y NO Authentication required")
        .await;
    drop(peer);
    running.finish().await;
    assert!(events(&owner).await.is_empty());
    cleanup(&owner).await;
}

mod bearer_idle {
    use super::{cleanup, fixture, start};
    use crate::common::{
        events,
        peer::{self, Peer},
        server,
    };
    use base64::{engine::general_purpose::STANDARD, Engine};
    use futures_util::future::BoxFuture;
    use setjoin_imap::{AuthHooks, BearerIdentity, MailboxChange, MailboxChanges};
    use std::{num::NonZeroU32, sync::Arc};
    use tokio::{io::BufReader, net::TcpStream, sync::broadcast};

    struct Verifier;
    impl AuthHooks for Verifier {
        fn verify_bearer<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Option<BearerIdentity>> {
            Box::pin(async move {
                let (user_id, email) = match token {
                    "accepted" => (9343011, "alice@imap1.test"),
                    "disabled" => (9343012, "bob@imap1.test"),
                    _ => return None,
                };
                Some(BearerIdentity {
                    user_id,
                    email: email.into(),
                })
            })
        }
    }

    struct Changes(broadcast::Sender<MailboxChange>);
    impl MailboxChanges for Changes {
        fn subscribe(
            &self,
            user_id: i64,
            mailbox_id: i64,
            tag_id: i64,
        ) -> Option<broadcast::Receiver<MailboxChange>> {
            assert_eq!((user_id, mailbox_id), (9343011, 9343021));
            assert!(tag_id > 0);
            Some(self.0.subscribe())
        }
    }

    async fn expect_failure(peer: &mut Peer, oauth: bool) {
        let (json, ack) = if oauth {
            (
                r#"{"status":"invalid_token","schemes":"bearer"}"#,
                "AQ==\r\n",
            )
        } else {
            (r#"{"status":"401","schemes":"bearer"}"#, "\r\n")
        };
        peer.expect("error challenge", &format!("+ {}", STANDARD.encode(json)))
            .await;
        peer.send(ack).await;
        peer.expect(
            "denial",
            "a NO [AUTHENTICATIONFAILED] Authentication failed",
        )
        .await;
        peer.send("b SELECT Inbox\r\n").await;
        peer.expect("no session", "b NO Authentication required")
            .await;
    }

    #[tokio::test]
    async fn starttls_sasl_frames_and_mailbox_policy() {
        let (db, owner) = fixture("imap-bearer").await;
        let running = start(server(&db, "starttls").with_auth_hooks(Arc::new(Verifier))).await;
        let mut peer = Peer::connect(running.addr, "starttls").await;
        for mechanism in ["XOAUTH2", "OAUTHBEARER"] {
            peer.send(format!("a AUTHENTICATE {mechanism} AQ==\r\n"))
                .await;
            peer.expect(
                "privacy",
                "a NO [PRIVACYREQUIRED] Must issue STARTTLS first",
            )
            .await;
        }
        peer.send("x STARTTLS extra\r\ny LOGOUT extra\r\n").await;
        peer.expect("no upgrade", "x BAD Invalid arguments").await;
        peer.expect("still connected", "y BAD Invalid arguments")
            .await;
        peer.send("t STARTTLS\r\n").await;
        peer.expect("upgrade", "t OK Begin TLS negotiation now")
            .await;
        let mut peer = peer.upgrade().await;
        peer.send("c CAPABILITY\r\n").await;
        peer.expect(
            "mechanisms",
            &format!(
                "* CAPABILITY {} AUTH=XOAUTH2 AUTH=OAUTHBEARER",
                peer::BEFORE_AUTH
            ),
        )
        .await;
        peer.expect("capability", "c OK CAPABILITY completed").await;
        peer.send("a AUTHENTICATE OAUTHBEARER AB==\r\n").await;
        peer.expect("base64", "a BAD Invalid base64").await;
        let malformed = STANDARD.encode(b"user=a\x01auth=Bearer bad\0input\x01\x01");
        peer.send(format!("a AUTHENTICATE XOAUTH2 {malformed}\r\n"))
            .await;
        peer.expect("NUL", "a BAD Invalid bearer credentials").await;
        assert!(events(&owner).await.is_empty());

        for (name, payload) in [
            (
                "OAUTHBEARER",
                "n,a=alice@imap1.test,\x01auth=Bearer refused\x01\x01",
            ),
            (
                "XOAUTH2",
                "user=alice@imap1.test\x01auth=Bearer refused\x01\x01",
            ),
            (
                "XOAUTH2",
                "user=bob@imap1.test\x01auth=Bearer accepted\x01\x01",
            ),
            ("OAUTHBEARER", "n,,\x01auth=Bearer disabled\x01\x01"),
        ] {
            peer.send(format!(
                "a AUTHENTICATE {name} {}\r\n",
                STANDARD.encode(payload)
            ))
            .await;
            expect_failure(&mut peer, name == "OAUTHBEARER").await;
        }
        peer.send("a AUTHENTICATE oauthbearer\r\n").await;
        peer.expect("continuation", "+ ").await;
        let response = STANDARD
            .encode(b"n,,\x01host=mail.example.test\x01port=143\x01auth=Bearer accepted\x01\x01");
        peer.send(format!("{response}\r\n")).await;
        peer.expect("verified", "a OK AUTHENTICATE completed").await;
        peer.send("s SELECT Inbox\r\n").await;
        peer.expect_all("authorized", peer::selected("s", false, 0, 1111, 7))
            .await;
        let audit = events(&owner).await;
        assert_eq!(audit.len(), 5);
        assert!(audit.iter().all(|event| event["provider"] == "jwt"));
        assert_eq!(audit[0]["event"], "login_failed");
        assert_eq!(audit[4]["user"], 9343011);
        assert_eq!(audit[4]["email"], "alice@imap1.test");
        drop(peer);
        running.finish().await;
        cleanup(&owner).await;
    }

    #[tokio::test]
    async fn implicit_tls_xoauth2_and_selected_idle_push_until_done() {
        let (db, owner) = fixture("imap-bearer-idle").await;
        let (tx, _) = broadcast::channel(8);
        let running = start(
            server(&db, "tls")
                .with_auth_hooks(Arc::new(Verifier))
                .with_mailbox_changes(Arc::new(Changes(tx.clone()))),
        )
        .await;
        let socket = TcpStream::connect(running.addr).await.unwrap();
        let mut peer = Peer::Plain(BufReader::new(socket)).upgrade().await;
        peer.expect(
            "greeting",
            &format!(
                "* OK [CAPABILITY {} AUTH=XOAUTH2 AUTH=OAUTHBEARER IDLE] mailserver ready",
                peer::BEFORE_AUTH
            ),
        )
        .await;
        let payload = STANDARD.encode(b"user=alice@imap1.test\x01auth=Bearer accepted\x01\x01");
        peer.send(format!("a AUTHENTICATE XOAUTH2 {payload}\r\n"))
            .await;
        peer.expect("authenticated", "a OK AUTHENTICATE completed")
            .await;
        peer.send("u IDLE\r\n").await;
        peer.expect("unselected", "+ idling").await;
        assert_eq!(tx.receiver_count(), 0);
        peer.send("DONE\r\ns SELECT Inbox\r\n").await;
        peer.expect("complete", "u OK IDLE completed").await;
        peer.expect_all("selected", peer::selected("s", false, 0, 1111, 7))
            .await;
        peer.send("v UNSELECT extra\r\nb IDLE extra\r\nn NOOP\r\n")
            .await;
        peer.expect("still selected", "v BAD Invalid arguments")
            .await;
        peer.expect("no continuation", "b BAD Invalid arguments")
            .await;
        peer.expect("still in command mode", "n OK NOOP completed")
            .await;
        assert_eq!(tx.receiver_count(), 0);
        peer.send("i IDLE\r\n").await;
        peer.expect("subscribed", "+ idling").await;
        assert_eq!(tx.send(MailboxChange::Exists(4)).unwrap(), 1);
        peer.expect("new mail", "* 4 EXISTS").await;
        tx.send(MailboxChange::Expunge {
            sequence: NonZeroU32::new(2).unwrap(),
            uid: NonZeroU32::new(5).unwrap(),
        })
        .unwrap();
        peer.expect("removed", "* 2 EXPUNGE").await;
        peer.send("DONE\r\nn NOOP\r\n").await;
        peer.expect("done", "i OK IDLE completed").await;
        peer.expect("framing", "n OK NOOP completed").await;
        assert_eq!(tx.receiver_count(), 0);
        drop(peer);
        running.finish().await;
        cleanup(&owner).await;
    }

    #[tokio::test]
    async fn missing_verifier_denies_and_oversized_continuation_closes() {
        let (db, owner) = fixture("imap-bearer-unwired").await;
        let running = start(server(&db, "tls")).await;
        let mut peer = Peer::connect(running.addr, "tls").await;
        let response = STANDARD.encode(b"user=alice@imap1.test\x01auth=Bearer accepted\x01\x01");
        peer.send("a AUTHENTICATE XOAUTH2\r\n").await;
        peer.expect("initial challenge", "+ ").await;
        peer.send("*\r\n").await;
        peer.expect("cancel", "a BAD Authentication cancelled")
            .await;
        peer.send(format!("a AUTHENTICATE XOAUTH2 {response}\r\n"))
            .await;
        expect_failure(&mut peer, false).await;
        peer.send("a AUTHENTICATE OAUTHBEARER\r\n").await;
        peer.expect("challenge", "+ ").await;
        peer.send(format!("{}\r\nx NOOP\r\n", "A".repeat(16 * 1024 + 1)))
            .await;
        peer.expect("overflow", "a BAD Continuation line too long")
            .await;
        peer.eof("discard tail").await;
        drop(peer);
        running.finish().await;
        cleanup(&owner).await;
    }
}
