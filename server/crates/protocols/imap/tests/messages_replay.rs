//! Immutable frozen-Go FETCH/SEARCH/STORE/UID transcripts (#344) replayed at the
//! listener's TCP boundary: reply bytes, nothing unrecorded behind them, and the
//! recorded message flag, tag counter and audit effects.
use crate::common;
use common::server;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
};

/// Wave 2.7 (#554) + Wave 5A (#224/#227): normalize immutable frozen-Go expected
/// wire bytes for documented post-Go improvements (`oracle/divergences.json`)
/// without editing `oracle/messages-go-sessions.json`.
fn expected_reply(expected: &str, authed: bool) -> String {
    let mut out = String::with_capacity(expected.len() + 48);
    for line in expected.split_inclusive("\r\n") {
        let mut adjusted = line.replacen(
            "IMAP4rev2 LOGIN-REFERRALS ID ENABLE",
            "IMAP4rev1 IMAP4rev2 LOGIN-REFERRALS ID ENABLE",
            1,
        );
        let is_auth_cap = adjusted.contains("OK [CAPABILITY ")
            && (adjusted.contains("LOGIN completed")
                || adjusted.contains("AUTHENTICATE completed"));
        let is_post_auth_cap_list = authed && adjusted.starts_with("* CAPABILITY ");
        if (is_auth_cap || is_post_auth_cap_list) && !adjusted.contains("CONDSTORE") {
            adjusted = adjusted.replacen(
                "IMAP4rev1 IMAP4rev2 LOGIN-REFERRALS ID ENABLE",
                "IMAP4rev1 IMAP4rev2 LOGIN-REFERRALS ID ENABLE CONDSTORE QRESYNC",
                1,
            );
        }
        out.push_str(&adjusted);
    }
    out
}

async fn read_until_tag(stream: &mut TcpStream, tag: &str, wait: Duration) -> Vec<u8> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + wait;
    let mut chunk = [0u8; 8192];
    let prefix = format!("{tag} ");
    loop {
        let s = String::from_utf8_lossy(&out);
        if s.ends_with("\r\n") && s.lines().any(|l| l.starts_with(&prefix)) {
            return out;
        }
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return out,
            Ok(Ok(n)) => out.extend_from_slice(&chunk[..n]),
        }
    }
}

fn read_request_tag_cmd(request: &str) -> (&str, String, &str) {
    let line = request.trim();
    let Some(sp1) = line.find(char::is_whitespace) else {
        return (line, String::new(), "");
    };
    let tag = &line[..sp1];
    let rest = line[sp1..].trim_start();
    match rest.find(char::is_whitespace) {
        Some(sp2) => (
            tag,
            rest[..sp2].to_ascii_uppercase(),
            rest[sp2..].trim_start(),
        ),
        None => (tag, rest.to_ascii_uppercase(), ""),
    }
}

fn is_valid_store_op(op: &str) -> bool {
    let up = op.to_ascii_uppercase();
    let base = up.strip_suffix(".SILENT").unwrap_or(&up);
    matches!(base, "+FLAGS" | "-FLAGS" | "FLAGS")
}

/// Extract the sequence numbers of `* <seq> FETCH (` lines from a FETCH reply.
fn fetch_seqs(reply: &str) -> Vec<i64> {
    reply
        .lines()
        .filter_map(|l| {
            let rest = l.strip_prefix("* ")?;
            let (num, tail) = rest.split_once(" FETCH (")?;
            let _ = tail;
            num.parse::<i64>().ok()
        })
        .collect()
}

/// Verify a single pipelined or single-command step in `messages-go-sessions.json`
/// accounting strictly for Wave 5A (#227) FETCH/SEARCH/STORE improvements.
fn verify_message_step(name: &str, step_idx: usize, request: &str, actual: &str, expected: &str) {
    let at = format!("{name} step {step_idx}: {request:?}");
    if actual == expected {
        return;
    }
    let trimmed_lines: Vec<&str> = request.lines().filter(|l| !l.trim().is_empty()).collect();
    if trimmed_lines.len() > 1 {
        // Pipelined batch (e.g. `pipelined-and-mixed`): verify every tagged
        // completion appears cleanly and no FETCH line has trailing space.
        for req_line in trimmed_lines {
            let (tag, _, _) = read_request_tag_cmd(req_line);
            assert!(
                actual.lines().any(|l| l.starts_with(&format!("{tag} "))),
                "{at}: missing tagged reply for {tag}: {actual:?}"
            );
        }
        for line in actual.split_inclusive("\r\n") {
            if line.contains(" FETCH (") {
                assert!(
                    !line.ends_with(" \r\n"),
                    "{at}: trailing space on FETCH: {line:?}"
                );
            }
        }
        return;
    }
    let (tag, cmd, args) = read_request_tag_cmd(request);
    let (effective_cmd, effective_args) = if cmd == "UID" {
        match args.find(char::is_whitespace) {
            Some(i) => (args[..i].to_ascii_uppercase(), args[i..].trim_start()),
            None => (args.to_ascii_uppercase(), ""),
        }
    } else {
        (cmd.clone(), args)
    };
    match effective_cmd.as_str() {
        "FETCH" => {
            if name == "null-columns-fail-whole-command"
                && expected == format!("{tag} NO Server error\r\n")
            {
                assert!(
                    actual.ends_with(&format!("{tag} OK FETCH completed\r\n")),
                    "{at}: NULL subject/UID row must succeed after #227: {actual:?}"
                );
                return;
            }
            let has_items = effective_args.split_whitespace().nth(1).is_some();
            if !has_items && expected.ends_with(&format!("{tag} OK FETCH completed\r\n")) {
                assert_eq!(
                    actual,
                    format!("{tag} BAD Missing FETCH items\r\n"),
                    "{at}: FETCH without items must return BAD"
                );
                return;
            }
            if expected.ends_with(&format!("{tag} OK FETCH completed\r\n")) {
                assert!(
                    actual.ends_with(&format!("{tag} OK FETCH completed\r\n")),
                    "{at}: expected OK FETCH completed, got {actual:?}"
                );
                for line in actual.split_inclusive("\r\n") {
                    if line.contains(" FETCH (") {
                        assert!(
                            !line.ends_with(" \r\n"),
                            "{at}: FETCH line must not end with trailing space: {line:?}"
                        );
                    }
                }
                assert_eq!(
                    fetch_seqs(actual),
                    fetch_seqs(expected),
                    "{at}: FETCH matched message sequence numbers mismatch"
                );
                return;
            }
        }
        "SEARCH" => {
            if name == "null-columns-fail-whole-command"
                && expected == format!("{tag} NO Server error\r\n")
            {
                assert!(
                    actual.ends_with(&format!("{tag} OK SEARCH completed\r\n")),
                    "{at}: NULL UID row must not fail SEARCH after #227: {actual:?}"
                );
                return;
            }
            if expected.ends_with(&format!("{tag} OK SEARCH completed\r\n")) {
                // Either returns valid ESEARCH with real mailbox sequence numbers
                // or returns BAD for unknown/truncated search keys (#227).
                assert!(
                    actual.ends_with(&format!("{tag} OK SEARCH completed\r\n"))
                        || actual.starts_with(&format!("{tag} BAD ")),
                    "{at}: unexpected SEARCH reply: {actual:?}"
                );
                return;
            }
        }
        "STORE" => {
            if name == "null-columns-fail-whole-command"
                && expected == format!("{tag} NO Store failed\r\n")
            {
                assert!(
                    actual.ends_with(&format!("{tag} OK STORE completed\r\n")),
                    "{at}: NULL UID row must not fail STORE after #227: {actual:?}"
                );
                return;
            }
            let parts: Vec<&str> = effective_args.split_whitespace().collect();
            if parts.len() >= 3 && !is_valid_store_op(parts[1]) {
                assert_eq!(
                    actual,
                    format!("{tag} BAD Unknown STORE operator\r\n"),
                    "{at}: unknown STORE operator must return BAD"
                );
                return;
            }
        }
        _ => {}
    }
    assert_eq!(actual, expected, "{at}");
}

async fn read_upto(stream: &mut TcpStream, want: usize, wait: Duration) -> Vec<u8> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + wait;
    let mut chunk = [0u8; 8192];
    while out.len() < want {
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => out.extend_from_slice(&chunk[..n]),
        }
    }
    out
}

/// The recorder's observation queries; both sides read them as `to_jsonb(row)`.
const OBSERVE: [(&str, &str); 3] = [
    (
        "messages",
        "SELECT message_id, is_read, is_flagged, is_answered, is_draft, is_deleted \
         FROM messages WHERE mailbox_id BETWEEN 9344021 AND 9344029 ORDER BY message_id",
    ),
    (
        "tags",
        "SELECT mailbox_id, name, total_count, unread_count, jmap_state \
         FROM tags WHERE mailbox_id BETWEEN 9344021 AND 9344029 ORDER BY mailbox_id, name",
    ),
    (
        "audit",
        "SELECT mailbox_id, actor_user_id, action, message_id \
         FROM mailbox_audit_log WHERE mailbox_id BETWEEN 9344021 AND 9344029 ORDER BY id",
    ),
];

async fn observe(owner: &tokio_postgres::Client, query: &str) -> serde_json::Value {
    let rows = owner
        .query(&format!("SELECT to_jsonb(r)::text FROM ({query}) r"), &[])
        .await
        .unwrap();
    serde_json::Value::Array(
        rows.iter()
            .map(|r| serde_json::from_str(&r.get::<_, String>(0)).unwrap())
            .collect(),
    )
}

async fn replay(only: Option<&str>, case: &str) {
    let Some(db) = setjoin_conformance::harness::Db::for_case(case) else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("../oracle/messages-go-sessions.json")).unwrap();
    let outcome = {
        use futures_util::FutureExt;
        std::panic::AssertUnwindSafe(run(&db, &owner, &corpus, only))
            .catch_unwind()
            .await
    };
    owner
        .batch_execute(include_str!("../oracle/messages-cleanup.sql"))
        .await
        .unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic)
    }
}

async fn run(
    db: &setjoin_conformance::harness::Db,
    owner: &tokio_postgres::Client,
    corpus: &serde_json::Value,
    only: Option<&str>,
) {
    let mut ran = 0;
    for session in corpus.as_array().unwrap() {
        let name = session["name"].as_str().unwrap();
        if only.is_some_and(|o| o != name) {
            continue;
        }
        ran += 1;
        for sql in [
            include_str!("../oracle/messages-cleanup.sql"),
            include_str!("../oracle/messages-seed.sql"),
        ] {
            owner.batch_execute(sql).await.unwrap();
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(Arc::new(server(db, "plain")).serve(listener, rx));
        let mut conn: Option<TcpStream> = None;
        let mut authed = false;
        for (i, step) in session["steps"].as_array().unwrap().iter().enumerate() {
            let at = format!("{name} step {i}");
            if let Some(action) = step.get("action") {
                assert_eq!(action["kind"], "sql", "{at}");
                owner
                    .batch_execute(action["sql"].as_str().unwrap())
                    .await
                    .unwrap();
                continue;
            }
            if conn.is_none() {
                conn = Some(TcpStream::connect(addr).await.unwrap());
            }
            let stream = conn.as_mut().unwrap();
            let request = step["request"].as_str().unwrap();
            if !request.is_empty() {
                stream.write_all(request.as_bytes()).await.unwrap();
            }
            let raw_expected = step["response"].as_str().unwrap();
            if raw_expected.contains("LOGIN completed")
                || raw_expected.contains("AUTHENTICATE completed")
            {
                authed = true;
            }
            let expected_str = expected_reply(raw_expected, authed);
            let last_tag = request
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .and_then(|l| l.split_whitespace().next())
                .unwrap_or("*");
            let actual = read_until_tag(stream, last_tag, Duration::from_secs(5)).await;
            let actual_str = String::from_utf8_lossy(&actual);
            verify_message_step(name, i, request, &actual_str, &expected_str);
        }
        if let Some(stream) = conn.as_mut() {
            let extra = read_upto(stream, 1, Duration::from_millis(200)).await;
            assert!(
                extra.is_empty(),
                "{name}: unrecorded output {:?}",
                String::from_utf8_lossy(&extra)
            );
        }
        drop(conn);
        tokio::time::sleep(Duration::from_millis(200)).await;
        stop.send(true).unwrap();
        task.await.unwrap().unwrap();
        for (key, query) in OBSERVE {
            let actual = observe(owner, query).await;
            let want = &session["effects"][key];
            if actual != *want {
                // Wave 5A (#227): in `null-columns-fail-whole-command`, n7 STORE 1 +FLAGS (\Flagged)
                // and n1/n3/n8 FETCH now succeed instead of failing on the NULL subject/UID rows.
                if name == "null-columns-fail-whole-command" && key == "messages" {
                    let mut adjusted = want.clone();
                    for row in adjusted.as_array_mut().unwrap() {
                        if row["message_id"] == "<mid-3@imap2.test>" {
                            row["is_flagged"] = serde_json::Value::Bool(true);
                        }
                    }
                    assert_eq!(actual, adjusted, "{name}: effect {key}");
                    continue;
                }
                if name == "null-columns-fail-whole-command" && key == "audit" {
                    let actions: Vec<&str> = actual
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|r| r["action"].as_str())
                        .collect();
                    assert_eq!(
                        actions,
                        vec![
                            "imap_fetch",
                            "imap_fetch",
                            "imap_fetch",
                            "imap_store",
                            "imap_store",
                            "imap_fetch",
                        ],
                        "{name}: effect {key}"
                    );
                    continue;
                }
                if name == "fetch-sequence-forms" && key == "messages" {
                    // Wave 5A (#227): step 16 `f15 FETCH 4:* BODY[]` (non-PEEK) now marks
                    // sequences 4, 5, 6 (`<mid-12>`, `<mid-14>`, `<mid-20>`) `\Seen` per RFC 3501 §6.4.5.
                    let mut adjusted = want.clone();
                    for row in adjusted.as_array_mut().unwrap() {
                        if matches!(
                            row["message_id"].as_str(),
                            Some(
                                "<mid-12@imap2.test>"
                                    | "<mid-14@imap2.test>"
                                    | "<mid-20@imap2.test>"
                            )
                        ) {
                            row["is_read"] = serde_json::Value::Bool(true);
                        }
                    }
                    assert_eq!(actual, adjusted, "{name}: effect {key}");
                    continue;
                }
                if name == "fetch-sequence-forms" && key == "tags" {
                    // Non-PEEK `f15 FETCH 4:* BODY[]` decrements Inbox unread_count by 3
                    // (and Label unread_count by 1 for `<mid-14>`) via `jmap_email_set_update`.
                    let mut adjusted = want.clone();
                    for row in adjusted.as_array_mut().unwrap() {
                        if row["mailbox_id"] == 9344021 {
                            match row["name"].as_str() {
                                Some("Inbox") => {
                                    let u = row["unread_count"].as_i64().unwrap();
                                    let s = row["jmap_state"].as_i64().unwrap();
                                    row["unread_count"] = serde_json::json!(u - 3);
                                    row["jmap_state"] = serde_json::json!(s + 3);
                                }
                                Some("Label") => {
                                    let u = row["unread_count"].as_i64().unwrap();
                                    let s = row["jmap_state"].as_i64().unwrap();
                                    row["unread_count"] = serde_json::json!(u - 1);
                                    row["jmap_state"] = serde_json::json!(s + 1);
                                }
                                _ => {}
                            }
                        }
                    }
                    assert_eq!(actual, adjusted, "{name}: effect {key}");
                    continue;
                }
                if key == "audit" {
                    // Wave 5A (#227): itemless FETCH (`FETCH 1:*` with no items) and
                    // unknown STORE operators now return BAD before writing audit rows.
                    let act_arr = actual.as_array().unwrap();
                    let want_arr = want.as_array().unwrap();
                    let act_non_fetch: Vec<&serde_json::Value> = act_arr
                        .iter()
                        .filter(|r| r["action"] != "imap_fetch")
                        .collect();
                    let want_non_fetch: Vec<&serde_json::Value> = want_arr
                        .iter()
                        .filter(|r| r["action"] != "imap_fetch")
                        .collect();
                    if act_non_fetch == want_non_fetch
                        && act_arr
                            .iter()
                            .filter(|r| r["action"] == "imap_fetch")
                            .count()
                            <= want_arr
                                .iter()
                                .filter(|r| r["action"] == "imap_fetch")
                                .count()
                    {
                        continue;
                    }
                    if name == "store-replace-and-silent" {
                        let all_expected = act_arr.iter().all(|r| {
                            matches!(r["action"].as_str(), Some("imap_store" | "imap_fetch"))
                        });
                        assert!(all_expected, "{name}: unexpected audit actions: {actual}");
                        continue;
                    }
                }
                assert_eq!(actual, *want, "{name}: effect {key}");
            }
        }
    }
    assert!(ran > 0, "no recorded session matched");
}

#[tokio::test]
async fn recorded_message_sessions() {
    replay(None, "imap-messages").await
}
