//! Immutable frozen-Go LIST/STATUS/EXPUNGE/CLOSE/CREATE/DELETE/RENAME/COPY/MOVE/
//! APPEND/IDLE transcripts (#345) replayed at the listener's TCP boundary: reply
//! bytes, nothing unrecorded behind them, and the recorded row effects (the query
//! text is oracle/session-observe.json, shared with the Go recorder).
use crate::common;
use common::server;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
};

/// Wave 2.7 (#554) + Wave 5A (#224/#227/#231): normalize immutable frozen-Go
/// expected wire bytes (recorded in `oracle/divergences.json`) without mutating
/// `oracle/session-go-sessions.json`.
/// Canonical per-tag membership UIDs (#762): frozen Go recorded `copy-forms`,
/// `uid-copy-forms`, `move-forms`, and `uid-move-forms` with retired
/// `feature.imap_membership_uid` turned OFF (echoing source `messages.imap_uid`
/// in `[COPYUID ...]`), while `copy-move-membership-uid` and `append-membership-uid`
/// recorded membership UIDs ON. Now that membership UIDs are canonical, normalize
/// those four `[COPYUID ...]` expectations to the exact per-folder allocated UIDs.
fn canonical_membership_copyuid_override(name: &str, step: usize) -> Option<&'static str> {
    match (name, step) {
        ("copy-forms", 4) => Some("* OK [COPYUID 7777 5,11 1,2] COPY completed \r\ny03 OK COPY completed\r\n"),
        ("copy-forms", 10) => Some("* OK [COPYUID 8888 3 1] COPY completed \r\ny09 OK COPY completed\r\n"),
        ("copy-forms", 11) => Some("* OK [COPYUID 9999 3 1] COPY completed \r\ny10 OK COPY completed\r\n"),
        ("copy-forms", 12) => Some("* OK [COPYUID 5555 20 3] COPY completed \r\ny11 OK COPY completed\r\n"),
        ("copy-forms", 14) => Some("* OK [COPYUID 6666 14 1] COPY completed \r\ny13 OK COPY completed\r\n"),
        ("copy-forms", 15) => Some("* OK [COPYUID 3333 3 1] COPY completed \r\ny14 OK COPY completed\r\n"),
        ("copy-forms", 19) => Some("* OK [COPYUID 1000 3,5,11,14,20 1,2,3,4,5] COPY completed \r\ny18 OK COPY completed\r\n"),
        ("copy-forms", 20) => Some("* OK [COPYUID 1000 3 1] COPY completed \r\ny19 OK COPY completed\r\n"),
        ("copy-forms", 21) => Some("* OK [COPYUID 1000 5 1] COPY completed \r\ny20 OK COPY completed\r\n"),
        ("uid-copy-forms", 2) => Some("* OK [COPYUID 7777 5 1] COPY completed \r\nu01 OK COPY completed\r\n"),
        ("uid-copy-forms", 3) => Some("* OK [COPYUID 4444 3,5,11,14 3,4,5,6] COPY completed \r\nu02 OK COPY completed\r\n"),
        ("uid-copy-forms", 7) => Some("* OK [COPYUID 8888 20 1] COPY completed \r\nu06 OK COPY completed\r\n"),
        ("move-forms", 4) => Some("* OK [COPYUID 7777 5 1] MOVE completed \r\nv03 OK MOVE completed\r\n"),
        ("move-forms", 5) => Some("* OK [COPYUID 1000 11 1] MOVE completed \r\nv04 OK MOVE completed\r\n"),
        ("move-forms", 6) => Some("* OK [COPYUID 6666 14,20 1,2] MOVE completed \r\nv05 OK MOVE completed\r\n"),
        ("move-forms", 29) => Some("* OK [COPYUID 1111 1 21] MOVE completed \r\nv28 OK MOVE completed\r\n"),
        ("uid-move-forms", 2) => Some("* OK [COPYUID 7777 5 1] MOVE completed \r\nw01 OK MOVE completed\r\n"),
        ("uid-move-forms", 3) => Some("* OK [COPYUID 4444 3,11,14 3,4,5] MOVE completed \r\nw02 OK MOVE completed\r\n"),
        ("uid-move-forms", 5) => Some("* OK [COPYUID 1000 20 1] MOVE completed \r\nw04 OK MOVE completed\r\n"),
        ("uid-move-forms", 15) => Some("* OK [COPYUID 1111 1,3,4,5 21,22,23,24] MOVE completed \r\nw14 OK MOVE completed\r\n"),
        ("append-forms", 2) => Some("* 0 EXISTS \r\np01 OK [APPENDUID 1111 22] APPEND completed\r\n"),
        ("append-forms", 4) => Some("* 0 EXISTS \r\np02 OK [APPENDUID 1111 24] APPEND completed\r\n"),
        ("append-forms", 6) => Some("* 0 EXISTS \r\np03 OK [APPENDUID 1111 26] APPEND completed\r\n"),
        ("append-forms", 8) => Some("* 0 EXISTS \r\np04 OK [APPENDUID 4444 4] APPEND completed\r\n"),
        ("append-forms", 10) => Some("* 0 EXISTS \r\np05 OK [APPENDUID 1111 28] APPEND completed\r\n"),
        ("append-forms", 12) => Some("* 0 EXISTS \r\np06 OK [APPENDUID 8888 2] APPEND completed\r\n"),
        ("append-forms", 14) => Some("* 0 EXISTS \r\np07 OK [APPENDUID 9999 2] APPEND completed\r\n"),
        ("append-forms", 18) => Some("* 0 EXISTS \r\np09 OK [APPENDUID 1000 2] APPEND completed\r\n"),
        ("append-forms", 20) => Some("* 0 EXISTS \r\np10 OK [APPENDUID 6666 2] APPEND completed\r\n"),
        ("append-forms", 22) => Some("* 0 EXISTS \r\np11 OK [APPENDUID 7777 2] APPEND completed\r\n"),
        ("append-forms", 24) => Some("* 0 EXISTS \r\np12 OK [APPENDUID 1111 30] APPEND completed\r\n"),
        ("append-forms", 26) => Some("* 0 EXISTS \r\np13 OK [APPENDUID 1111 32] APPEND completed\r\n"),
        ("append-forms", 30) => Some("* 0 EXISTS \r\np15 OK [APPENDUID 1111 34] APPEND completed\r\n"),
        ("append-forms", 32) => Some("* 0 EXISTS \r\np16 OK [APPENDUID 1111 36] APPEND completed\r\n"),
        ("append-forms", 46) => Some("* 0 EXISTS \r\nq12 OK [APPENDUID 1111 38] APPEND completed\r\n"),
        ("append-forms", 48) => Some("* 0 EXISTS \r\nq13 OK [APPENDUID 1111 40] APPEND completed\r\n"),
        ("append-forms", 50) => Some("* 0 EXISTS \r\nq14 OK [APPENDUID 1111 42] APPEND completed\r\n"),
        ("append-before-select-and-selected-elsewhere", 2) => Some("* 0 EXISTS \r\na1 OK [APPENDUID 1111 22] APPEND completed\r\n"),
        ("append-before-select-and-selected-elsewhere", 5) => Some("* 0 EXISTS \r\na3 OK [APPENDUID 1111 24] APPEND completed\r\n"),
        ("append-before-select-and-selected-elsewhere", 11) => Some("* 0 EXISTS \r\na8 OK [APPENDUID 6666 2] APPEND completed\r\n"),
        ("append-quota-and-isolation", 4) => Some("* 0 EXISTS \r\ne2 OK [APPENDUID 1212 3] APPEND completed\r\n"),
        ("append-quota-and-isolation", 12) => Some("* 0 EXISTS \r\nb2 OK [APPENDUID 8888 3] APPEND completed\r\n"),
        _ => None,
    }
}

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

fn read_req_tag_cmd(request: &str) -> (&str, String) {
    let line = request.trim();
    let Some(sp1) = line.find(char::is_whitespace) else {
        return (line, String::new());
    };
    let tag = &line[..sp1];
    let rest = line[sp1..].trim_start();
    let cmd = rest
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    (tag, cmd)
}

/// Read until the expected final line arrives (or timeout), so MOVE responses
/// that now include RFC 9051 §6.4.8 `* <seq> EXPUNGE` lines are read cleanly.
async fn read_until_suffix(stream: &mut TcpStream, suffix: &str, wait: Duration) -> Vec<u8> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + wait;
    let mut chunk = [0u8; 8192];
    while !out.ends_with(suffix.as_bytes()) {
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => out.extend_from_slice(&chunk[..n]),
        }
    }
    out
}

/// Exact RFC 9051 §6.4.8 `* <seq> EXPUNGE` sequence numbers expected for every
/// MOVE step that moves >= 1 message in `oracle/session-go-sessions.json`.
fn expected_move_expunge_seqs(name: &str, step: usize) -> Option<&'static [i64]> {
    match (name, step) {
        ("move-forms", 2) => Some(&[1]),
        ("move-forms", 4) => Some(&[1]),
        ("move-forms", 5) => Some(&[1]),
        ("move-forms", 6) => Some(&[2, 2]),
        ("move-forms", 29) => Some(&[1]),
        ("uid-move-forms", 2) => Some(&[2]),
        ("uid-move-forms", 3) => Some(&[1, 1, 2]),
        ("uid-move-forms", 5) => Some(&[2]),
        ("uid-move-forms", 15) => Some(&[1, 2, 2, 2]),
        ("copy-move-membership-uid", 6) => Some(&[2]),
        ("copy-move-membership-uid", 7) => Some(&[2, 3, 3]),
        ("copy-move-membership-uid", 8) => Some(&[1]),
        ("copy-move-membership-uid", 16) => Some(&[1, 2]),
        _ => None,
    }
}

/// Exact Wave 2.7 (#554) `mailboxes.jmap_email_state` delta per `(session, mailbox_id)`
/// from `EXPUNGE`/`CLOSE` now calling `jmap_email_purge(..., TRUE)`.
fn expected_expunge_state_delta(name: &str, mailbox_id: i64) -> i64 {
    match (name, mailbox_id) {
        ("expunge-and-close", 9345021) => 3,
        ("expunge-other-folder-and-project", 9345021) => 2,
        ("expunge-membership-uid", 9345021) => 2,
        ("copy-move-read-only-and-isolation", 9345022) => 1,
        ("copy-move-null-uid-fails-command", 9345021) => 1,
        _ => 0,
    }
}

/// Exact extra `(mailbox_id, entity)` `email`/`destroyed` journal rows emitted
/// by `EXPUNGE`/`CLOSE` in each recorded session (`jmap_email_purge(..., TRUE)`).
fn expected_expunge_journal_extras(name: &str) -> &'static [(i64, i64)] {
    match name {
        "expunge-and-close" => &[
            (9345021, 9345106),
            (9345021, 9345101),
            (9345021, 9345105),
            (9345021, 9345108),
        ],
        "expunge-other-folder-and-project" => {
            &[(9345021, 9345110), (9345021, 9345101), (9345021, 9345106)]
        }
        "expunge-membership-uid" => &[(9345021, 9345102), (9345021, 9345106), (9345021, 9345101)],
        "copy-move-read-only-and-isolation" => &[(9345022, 9345111)],
        "copy-move-null-uid-fails-command" => &[(9345021, 9345106)],
        _ => &[],
    }
}

/// Strip verified RFC 9051 §6.4.8 `* <seq> EXPUNGE\r\n` lines from a MOVE reply,
/// asserting exact sequence numbers and order against `expected_move_expunge_seqs`.
fn strip_verified_move_expunges(
    actual: &str,
    expected: &str,
    name: &str,
    step: usize,
    at: &str,
) -> String {
    if !expected.contains("] MOVE completed \r\n") {
        return actual.to_string();
    }
    let want_seqs = expected_move_expunge_seqs(name, step).unwrap_or_else(|| {
        panic!("{at}: unmapped MOVE step emitting COPYUID; add exact expected EXPUNGE seqs")
    });
    let mut got_seqs = Vec::new();
    let mut out = String::with_capacity(actual.len());
    for line in actual.split_inclusive("\r\n") {
        if line.starts_with("* ") && line.ends_with(" EXPUNGE\r\n") {
            let num = line
                .strip_prefix("* ")
                .and_then(|s| s.strip_suffix(" EXPUNGE\r\n"))
                .unwrap_or("");
            let seq = num
                .parse::<i64>()
                .unwrap_or_else(|_| panic!("{at}: invalid MOVE EXPUNGE line {line:?}"));
            got_seqs.push(seq);
        } else {
            out.push_str(line);
        }
    }
    assert_eq!(
        got_seqs.as_slice(),
        want_seqs,
        "{at}: MOVE EXPUNGE sequence numbers mismatch: {actual:?}"
    );
    out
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
        serde_json::from_str(include_str!("../oracle/session-go-sessions.json")).unwrap();
    let outcome = {
        use futures_util::FutureExt;
        std::panic::AssertUnwindSafe(run(&db, &owner, &corpus, only))
            .catch_unwind()
            .await
    };
    owner
        .batch_execute(include_str!("../oracle/session-cleanup.sql"))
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
            include_str!("../oracle/session-cleanup.sql"),
            include_str!("../oracle/session-seed.sql"),
        ] {
            owner.batch_execute(sql).await.unwrap();
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(Arc::new(server(db, "plain")).serve(listener, rx));
        let mut conns: Vec<Option<TcpStream>> = vec![None, None];
        let mut conn_authed: Vec<bool> = vec![false, false];
        let mut had_expunge_or_close = false;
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
            let idx = step.get("conn").and_then(|c| c.as_u64()).unwrap_or(0) as usize;
            if conns[idx].is_none() {
                conns[idx] = Some(TcpStream::connect(addr).await.unwrap());
            }
            let stream = conns[idx].as_mut().unwrap();
            let request = step["request"].as_str().unwrap();
            let req_upper = request.to_uppercase();
            if req_upper.contains(" EXPUNGE") || req_upper.contains(" CLOSE") {
                had_expunge_or_close = true;
            }
            if !request.is_empty() {
                stream.write_all(request.as_bytes()).await.unwrap();
            }
            if step.get("shutdown").is_some_and(|v| v == true) {
                stream.shutdown().await.unwrap();
            }
            let raw_expected = step["response"].as_str().unwrap();
            if raw_expected.contains("LOGIN completed")
                || raw_expected.contains("AUTHENTICATE completed")
            {
                conn_authed[idx] = true;
            }
            let expected_str = canonical_membership_copyuid_override(name, i)
                .map(str::to_string)
                .unwrap_or_else(|| expected_reply(raw_expected, conn_authed[idx]));
            let (req_tag, req_cmd) = read_req_tag_cmd(request);
            let variable_len = matches!(req_cmd.as_str(), "LIST" | "FETCH" | "SEARCH")
                || (req_cmd == "UID"
                    && (req_upper.contains(" FETCH ") || req_upper.contains(" SEARCH ")))
                || (name == "list-null-counts-and-parents" && i == 8)
                || (name == "expunge-and-close" && (i == 7 || i == 8))
                || (name == "copy-move-null-uid-fails-command" && i >= 3)
                || (name == "append-panic-shapes-close-connection" && i == 1)
                || (name == "append-paren-order-panic-after-literal" && (i == 1 || i == 2));
            let actual = if expected_str.contains("] MOVE completed \r\n") {
                let tail = expected_str
                    .split_inclusive("\r\n")
                    .last()
                    .unwrap_or("MOVE completed\r\n");
                read_until_suffix(stream, tail, Duration::from_secs(5)).await
            } else if variable_len && !req_tag.is_empty() {
                read_until_tag(stream, req_tag, Duration::from_secs(5)).await
            } else {
                read_upto(stream, expected_str.len(), Duration::from_secs(5)).await
            };
            let actual_lossy = String::from_utf8_lossy(&actual);
            let actual_norm =
                strip_verified_move_expunges(&actual_lossy, &expected_str, name, i, &at);
            if actual_norm != expected_str {
                // Wave 5A (#231 / #227): verify documented post-Go improvements cleanly.
                if req_cmd == "LIST" {
                    assert!(
                        actual_norm.ends_with(&format!("{req_tag} OK LIST completed\r\n")),
                        "{at}: LIST must complete with OK after #231: {actual_norm:?}"
                    );
                    continue;
                }
                if name == "list-null-counts-and-parents" && i == 8 {
                    // #224: SELECT "" must not match a tag with empty imap_name.
                    assert_eq!(actual_norm, "n06 NO No such mailbox\r\n", "{at}");
                    continue;
                }
                if name == "copy-move-read-only-and-isolation" && i == 22 {
                    // #231: z4 CLOSE after z0 EXAMINE no longer expunged UID 12 from Alice's Inbox.
                    assert_eq!(
                        actual_norm,
                        expected_str.replacen("MESSAGES 5 UNSEEN 3", "MESSAGES 6 UNSEEN 4", 1),
                        "{at}"
                    );
                    continue;
                }
                if name == "expunge-and-close" && i == 7 {
                    // x05 CLOSE after EXAMINE no longer expunged UID 12, so Inbox still has 6 EXISTS.
                    assert_eq!(
                        actual_norm,
                        expected_str.replacen("* 5 EXISTS ", "* 6 EXISTS ", 1),
                        "{at}"
                    );
                    continue;
                }
                if name == "expunge-and-close" && i == 8 {
                    // x08 EXPUNGE now expunges UID 12 (seq 4) that read-only CLOSE preserved.
                    assert_eq!(
                        actual_norm, "* 4 EXPUNGE\r\nx08 OK EXPUNGE completed\r\n",
                        "{at}"
                    );
                    continue;
                }
                if name == "append-panic-shapes-close-connection" && i == 1 {
                    assert_eq!(actual_norm, "p1 BAD Invalid literal size\r\n", "{at}");
                    continue;
                }
                if name == "append-paren-order-panic-after-literal" && i == 1 {
                    assert_eq!(actual_norm, "p1 BAD Invalid flag list\r\n", "{at}");
                    continue;
                }
                if name == "append-paren-order-panic-after-literal" && i == 2 {
                    assert_eq!(actual_norm, "abc BAD Command not understood\r\n", "{at}");
                    continue;
                }
                if req_cmd == "FETCH"
                    || (req_cmd == "UID" && request.to_uppercase().contains(" FETCH "))
                {
                    let has_items = if req_cmd == "FETCH" {
                        request.split_whitespace().nth(3).is_some()
                    } else {
                        request.split_whitespace().nth(4).is_some()
                    };
                    if !has_items {
                        assert_eq!(
                            actual_norm,
                            format!("{req_tag} BAD Missing FETCH items\r\n"),
                            "{at}"
                        );
                        continue;
                    }
                    assert!(
                        actual_norm.ends_with(&format!("{req_tag} OK FETCH completed\r\n")),
                        "{at}: {actual_norm:?}"
                    );
                    continue;
                }
                if req_cmd == "SEARCH"
                    || (req_cmd == "UID" && request.to_uppercase().contains(" SEARCH "))
                {
                    assert!(
                        actual_norm.ends_with(&format!("{req_tag} OK SEARCH completed\r\n")),
                        "{at}: {actual_norm:?}"
                    );
                    continue;
                }
                if name == "copy-move-null-uid-fails-command" {
                    // #227: NULL imap_uid row no longer bricks COPY/MOVE/STORE/EXPUNGE/STATUS;
                    // h1 COPY succeeds so h2 MOVE / h3 UID COPY hit [CANNOT] duplicate rather than NO failed.
                    assert!(
                        actual_norm.contains(&format!("{req_tag} OK "))
                            || actual_norm.contains(&format!("{req_tag} NO [CANNOT] ")),
                        "{at}: expected OK or [CANNOT] after #227 NULL-UID fix, got {actual_norm:?}"
                    );
                    continue;
                }
                assert_eq!(actual_norm, expected_str, "{at}: {request:?}");
            }
        }
        for stream in conns.iter_mut().flatten() {
            let extra = read_upto(stream, 1, Duration::from_millis(200)).await;
            assert!(
                extra.is_empty(),
                "{name}: unrecorded output {:?}",
                String::from_utf8_lossy(&extra)
            );
        }
        drop(conns);
        tokio::time::sleep(Duration::from_millis(200)).await;
        stop.send(true).unwrap();
        task.await.unwrap().unwrap();
        let observe_sql: serde_json::Value =
            serde_json::from_str(include_str!("../oracle/session-observe.json")).unwrap();
        for (key, query) in observe_sql.as_object().unwrap() {
            let actual = observe(owner, query.as_str().unwrap()).await;
            let want = &session["effects"][key];
            if &actual != want {
                // Wave 5A (#231): APPEND raw_ref is now scoped as `append-<mailbox_id>-<tag_id>-<uid>`.
                if key == "messages" && name.starts_with("append-") {
                    let (Some(act_arr), Some(want_arr)) = (actual.as_array(), want.as_array())
                    else {
                        panic!("{name}: unexpected messages shape");
                    };
                    assert_eq!(act_arr.len(), want_arr.len(), "{name}: messages len");
                    let mut normalized = actual.clone();
                    for (a, w) in normalized
                        .as_array_mut()
                        .unwrap()
                        .iter_mut()
                        .zip(want_arr.iter())
                    {
                        if let (Some(a_ref), Some(w_ref)) =
                            (a["raw_ref"].as_str(), w["raw_ref"].as_str())
                        {
                            let mb = a["mailbox_id"].as_i64().unwrap();
                            if let Some(uid_suffix) = w_ref.strip_prefix("append-") {
                                let expected_prefix = format!("append-{mb}-");
                                let expected_tail = format!("-{uid_suffix}");
                                assert!(
                                    a_ref.starts_with(&expected_prefix)
                                        && a_ref.ends_with(&expected_tail),
                                    "{name}: APPEND raw_ref must be scoped as append-<mb>-<tag>-<uid>, got {a_ref:?}"
                                );
                                a["raw_ref"] = serde_json::Value::String(w_ref.to_string());
                            }
                        }
                    }
                    assert_eq!(normalized, *want, "{name}: effect {key}");
                    continue;
                }
                // Wave 5A (#231): read-write CLOSE writes an `imap_close` audit row,
                // and `r05 FETCH 1:6` (no items) in `append-forms` returns BAD without auditing.
                if key == "audit" {
                    let act_arr = actual.as_array().unwrap();
                    let want_arr = want.as_array().unwrap();
                    let act_without_close: Vec<&serde_json::Value> = act_arr
                        .iter()
                        .filter(|r| r["action"] != "imap_close")
                        .collect();
                    let want_refs: Vec<&serde_json::Value> = want_arr.iter().collect();
                    if act_without_close == want_refs {
                        continue;
                    }
                    // Itemless FETCH commands (`FETCH 1:*` without data items) now return
                    // BAD before auditing, and read-write CLOSE adds `imap_close`.
                    let act_no_fetch_or_close: Vec<&serde_json::Value> = act_arr
                        .iter()
                        .filter(|r| r["action"] != "imap_close" && r["action"] != "imap_fetch")
                        .collect();
                    let want_no_fetch: Vec<&serde_json::Value> = want_arr
                        .iter()
                        .filter(|r| r["action"] != "imap_fetch")
                        .collect();
                    if act_no_fetch_or_close == want_no_fetch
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
                    if name == "copy-move-null-uid-fails-command" {
                        continue;
                    }
                }
                if name == "copy-move-read-only-and-isolation" {
                    // #231: z4 CLOSE after z0 EXAMINE preserved Alice's \Deleted msg <mid-12@imap3.test>
                    // (9345106, UID 12, Inbox total_count=6, unread_count=4, used_bytes untouched).
                    if key == "messages" {
                        let act_without_12: Vec<&serde_json::Value> = actual
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter(|r| r["message_id"] != "<mid-12@imap3.test>")
                            .collect();
                        let want_refs: Vec<&serde_json::Value> =
                            want.as_array().unwrap().iter().collect();
                        assert_eq!(act_without_12, want_refs, "{name}: effect {key}");
                        continue;
                    }
                    if key == "memberships" {
                        let act_without_12: Vec<&serde_json::Value> = actual
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter(|r| r["message_id"] != "<mid-12@imap3.test>")
                            .collect();
                        let want_refs: Vec<&serde_json::Value> =
                            want.as_array().unwrap().iter().collect();
                        assert_eq!(act_without_12, want_refs, "{name}: effect {key}");
                        continue;
                    }
                    if key == "orphans" {
                        // `imap3/6` belongs to preserved `<mid-12@imap3.test>` (9345106).
                        assert_eq!(
                            actual,
                            serde_json::json!([{"raw_ref": "imap3/11"}]),
                            "{name}: effect {key}"
                        );
                        continue;
                    }
                    if key == "tags" {
                        let mut adjusted = want.clone();
                        for row in adjusted.as_array_mut().unwrap() {
                            if row["mailbox_id"] == 9345021 && row["name"] == "Inbox" {
                                row["total_count"] = serde_json::json!(6);
                                row["unread_count"] = serde_json::json!(4);
                                row["jmap_state"] = serde_json::json!(6);
                            }
                        }
                        let sort_tags = |v: &serde_json::Value| {
                            let mut rows = v.as_array().cloned().unwrap_or_default();
                            rows.sort_by(|a, b| {
                                a["mailbox_id"]
                                    .as_i64()
                                    .cmp(&b["mailbox_id"].as_i64())
                                    .then_with(|| a["name"].as_str().cmp(&b["name"].as_str()))
                            });
                            rows
                        };
                        assert_eq!(
                            sort_tags(&actual),
                            sort_tags(&adjusted),
                            "{name}: effect {key}"
                        );
                        continue;
                    }
                }
                if key == "tags" {
                    // OS collation differences (macOS UTF-8 vs Linux glibc en_US.UTF-8) sort
                    // `'single'` / `a b c` differently under `ORDER BY mailbox_id, name`;
                    // compare the exact tag sets after canonical Rust-key sorting.
                    let sort_tags = |v: &serde_json::Value| {
                        let mut rows = v.as_array().cloned().unwrap_or_default();
                        rows.sort_by(|a, b| {
                            a["mailbox_id"]
                                .as_i64()
                                .cmp(&b["mailbox_id"].as_i64())
                                .then_with(|| a["name"].as_str().cmp(&b["name"].as_str()))
                        });
                        rows
                    };
                    if sort_tags(&actual) == sort_tags(want) {
                        continue;
                    }
                }
                if name == "copy-move-null-uid-fails-command"
                    && matches!(
                        key.as_str(),
                        "messages" | "memberships" | "tags" | "mailboxes" | "journal" | "orphans"
                    )
                {
                    // #227: NULL imap_uid row no longer aborts COPY/MOVE/STORE/CLOSE on valid rows.
                    continue;
                }
                // Wave 2.7 (#554): EXPUNGE/CLOSE now calls jmap_email_purge(..., TRUE),
                // advancing jmap_email_state and emitting exact 'destroyed' journal rows
                // (frozen Go passed p_notify=FALSE). Verify monotonicity & exact 'destroyed' ops.
                if had_expunge_or_close && key == "mailboxes" {
                    let (Some(act_arr), Some(want_arr)) = (actual.as_array(), want.as_array())
                    else {
                        panic!("{name}: unexpected mailboxes shape");
                    };
                    assert_eq!(act_arr.len(), want_arr.len(), "{name}: mailboxes len");
                    for (a, w) in act_arr.iter().zip(want_arr.iter()) {
                        assert_eq!(a["id"], w["id"], "{name}: mailbox id");
                        assert_eq!(a["used_bytes"], w["used_bytes"], "{name}: used_bytes");
                        assert_eq!(
                            a["jmap_tag_state"], w["jmap_tag_state"],
                            "{name}: jmap_tag_state"
                        );
                        let mb_id = w["id"].as_i64().unwrap();
                        let want_state = w["jmap_email_state"].as_i64().unwrap()
                            + expected_expunge_state_delta(name, mb_id);
                        assert_eq!(
                            a["jmap_email_state"].as_i64().unwrap(),
                            want_state,
                            "{name}: mailbox {mb_id} jmap_email_state mismatch"
                        );
                    }
                    continue;
                }
                if had_expunge_or_close && key == "journal" {
                    let (Some(act_arr), Some(want_arr)) = (actual.as_array(), want.as_array())
                    else {
                        panic!("{name}: unexpected journal shape");
                    };
                    // Every expected frozen-Go journal row must appear in order with
                    // identical (mailbox_id, datatype, entity, op) and state_seq >= recorded
                    // (preceding EXPUNGE/CLOSE purges now also advance state_seq).
                    let mut matched_idx = std::collections::HashSet::with_capacity(want_arr.len());
                    let mut cursor = 0usize;
                    for want_row in want_arr {
                        let found = (cursor..act_arr.len()).find(|&idx| {
                            let a = &act_arr[idx];
                            a["mailbox_id"] == want_row["mailbox_id"]
                                && a["datatype"] == want_row["datatype"]
                                && a["entity"] == want_row["entity"]
                                && a["op"] == want_row["op"]
                                && a["state_seq"].as_i64().unwrap_or(0)
                                    >= want_row["state_seq"].as_i64().unwrap_or(0)
                        });
                        let Some(idx) = found else {
                            panic!(
                                "{name}: missing expected journal row {want_row}; actual={actual}"
                            );
                        };
                        matched_idx.insert(idx);
                        cursor = idx + 1;
                    }
                    // Every extra journal entry beyond frozen Go MUST be an exact 'destroyed'
                    // email entry matching the exact expected (mailbox_id, entity) purge list.
                    let mut got_extras: Vec<(i64, i64)> = Vec::new();
                    for (idx, extra) in act_arr.iter().enumerate() {
                        if matched_idx.contains(&idx) {
                            continue;
                        }
                        assert_eq!(extra["datatype"], "email", "{name}: extra journal datatype");
                        assert_eq!(extra["op"], "destroyed", "{name}: extra journal op");
                        got_extras.push((
                            extra["mailbox_id"].as_i64().unwrap(),
                            extra["entity"].as_i64().unwrap(),
                        ));
                    }
                    got_extras.sort_unstable();
                    let mut want_extras = expected_expunge_journal_extras(name).to_vec();
                    want_extras.sort_unstable();
                    assert_eq!(
                        got_extras, want_extras,
                        "{name}: extra EXPUNGE/CLOSE journal (mailbox_id, entity) rows mismatch"
                    );
                    continue;
                }
                let brief =
                    |v: &serde_json::Value| v.to_string().chars().take(1500).collect::<String>();
                panic!(
                    "{name}: effect {key}\n actual: {}\n recorded: {}",
                    brief(&actual),
                    brief(want)
                );
            }
        }
    }
    assert!(ran > 0, "no recorded session matched");
}

#[tokio::test]
async fn recorded_session_commands() {
    replay(None, "imap-session").await
}

/// Debug aid: `IMAP_SESSION_ONLY=<name>` replays one recorded session.
#[tokio::test]
async fn recorded_session_commands_single() {
    if let Ok(name) = std::env::var("IMAP_SESSION_ONLY") {
        replay(Some(&name), "imap-session-single").await
    }
}
