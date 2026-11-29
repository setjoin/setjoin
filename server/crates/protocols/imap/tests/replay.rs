//! Immutable frozen-Go IMAP transcripts replayed at the listener's TCP boundary,
//! with the recorded audit/credential effects compared per session.
use crate::common;
use common::*;
use setjoin_imap::{ProtocolSessionRegistry, RevocationRow};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
};

enum Stream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}
impl Stream {
    async fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Stream::Plain(s) => s.write_all(bytes).await,
            Stream::Tls(s) => s.write_all(bytes).await,
        }
    }
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read(buf).await,
            Stream::Tls(s) => s.read(buf).await,
        }
    }
}

/// Wave 2.7 (#554) + Wave 5A (#224): normalize immutable frozen-Go expected wire
/// bytes for documented post-Go improvements (`oracle/divergences.json`):
/// - `IMAP4rev1` advertised alongside `IMAP4rev2`
/// - `CONDSTORE QRESYNC` advertised on authenticated CAPABILITY/LOGIN
/// - `AUTHENTICATE PLAIN` continuation `+ \r\n` instead of `+ Ready for additional data\r\n`
fn expected_reply(expected: &str, authed_after_step: bool) -> String {
    let mut out = String::with_capacity(expected.len() + 48);
    for line in expected.split_inclusive("\r\n") {
        if line == "+ Ready for additional data\r\n" {
            out.push_str("+ \r\n");
            continue;
        }
        let mut adjusted = line.replacen(
            "IMAP4rev2 LOGIN-REFERRALS ID ENABLE",
            "IMAP4rev1 IMAP4rev2 LOGIN-REFERRALS ID ENABLE",
            1,
        );
        let is_auth_cap = adjusted.contains("OK [CAPABILITY ")
            && (adjusted.contains("LOGIN completed")
                || adjusted.contains("AUTHENTICATE completed"));
        let is_post_auth_cap_list = authed_after_step && adjusted.starts_with("* CAPABILITY ");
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

/// Exact step-level overrides for the two `#224` bug-fix sessions in
/// `oracle/go-sessions.json` (keeping the golden JSON byte-immutable):
/// - `login-argument-quirks`: quoted password with repeated spaces now succeeds on LOGIN.
/// - `authenticate-continuation-line-limit`: >64 KiB continuation returns BAD and closes socket.
fn wave5_step_override(name: &str, step_idx: usize) -> Option<(&'static str, bool, bool)> {
    match (name, step_idx) {
        ("login-argument-quirks", 1) => Some((
            "a2 OK [CAPABILITY IMAP4rev1 IMAP4rev2 LOGIN-REFERRALS ID ENABLE CONDSTORE QRESYNC] LOGIN completed\r\n",
            true,
            false,
        )),
        ("login-argument-quirks", 2) => Some(("a3 BAD Already authenticated\r\n", false, false)),
        ("login-argument-quirks", 3) => Some((
            "AGphY2tAaW1hcDEudGVzdABJTUFQMSBzcGFjZWQgIHBhc3N3b3Jk BAD Command not understood\r\n",
            false,
            false,
        )),
        ("authenticate-continuation-line-limit", 1) => {
            Some(("a1 BAD Continuation line too long\r\n", false, true))
        }
        _ => None,
    }
}

/// Read until `want` bytes arrived, EOF, or the deadline; never hangs.
async fn read_upto(stream: &mut Stream, want: usize, wait: Duration) -> Vec<u8> {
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

async fn replay(filter: impl Fn(&serde_json::Value) -> bool, case: &str) {
    let Some(db) = setjoin_conformance::harness::Db::for_case(case) else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let outcome = {
        use futures_util::FutureExt;
        std::panic::AssertUnwindSafe(run(&db, &owner, filter))
            .catch_unwind()
            .await
    };
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic)
    }
}

async fn run(
    db: &setjoin_conformance::harness::Db,
    owner: &tokio_postgres::Client,
    filter: impl Fn(&serde_json::Value) -> bool,
) {
    seed(owner).await;
    let hashes: serde_json::Value =
        serde_json::from_str(include_str!("../oracle/password-hashes.json")).unwrap();
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("../oracle/go-sessions.json")).unwrap();
    let mut ran = 0;
    for session in corpus.as_array().unwrap().iter().filter(|s| filter(s)) {
        ran += 1;
        let name = session["name"].as_str().unwrap();
        reset_fixture(owner, &hashes).await;
        let registry = Arc::new(ProtocolSessionRegistry::default());
        let mut server = server(db, session["transport"].as_str().unwrap());
        if let Some(max) = session["per_user_max"].as_i64() {
            server = server.with_per_user_max(max);
        }
        if session["registry"] == true {
            server = server.with_session_registry(registry.clone());
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(Arc::new(server).serve(listener, rx));
        let tls = session["transport"] == "tls";
        let mut conns: Vec<Option<Stream>> = Vec::new();
        let mut conn_authed: Vec<bool> = Vec::new();
        for (i, step) in session["steps"].as_array().unwrap().iter().enumerate() {
            let at = format!("{name} step {i}");
            if let Some(ms) = step["sleep_ms"].as_u64() {
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            if let Some(action) = step.get("action") {
                assert_eq!(action["kind"], "revoke_all", "{at}");
                registry.apply(&RevocationRow {
                    user_id: action["user"].as_i64().unwrap(),
                    not_before: SystemTime::now()
                        + Duration::from_secs(action["not_before_offset_s"].as_u64().unwrap()),
                    expires_at: None,
                    scope_all: true,
                });
                continue;
            }
            let idx = step["conn"].as_u64().unwrap_or(0) as usize;
            while conns.len() <= idx {
                conns.push(None);
                conn_authed.push(false);
            }
            if conns[idx].is_none() {
                let socket = TcpStream::connect(addr).await.unwrap();
                conns[idx] = Some(if tls {
                    Stream::Tls(Box::new(tls_client(socket).await))
                } else {
                    Stream::Plain(socket)
                });
            }
            let stream = conns[idx].as_mut().unwrap();
            let request = step["request"].as_str().unwrap();
            if !request.is_empty() {
                // A write to an already-closed peer is a recorded outcome, not a failure.
                let _ = stream.write(request.as_bytes()).await;
            }
            let raw_expected = step["response"].as_str().unwrap();
            let (expected_str, expect_eof) =
                if let Some((ov, sets_auth, eof)) = wave5_step_override(name, i) {
                    if sets_auth {
                        conn_authed[idx] = true;
                    }
                    (ov.to_string(), eof)
                } else {
                    if raw_expected.contains("LOGIN completed")
                        || raw_expected.contains("AUTHENTICATE completed")
                    {
                        conn_authed[idx] = true;
                    }
                    (
                        expected_reply(raw_expected, conn_authed[idx]),
                        step["until"] == "eof",
                    )
                };
            let expected = expected_str.as_bytes();
            let wait = match step["until"].as_str().unwrap() {
                "eof" | "none" => Duration::from_millis(1500),
                _ => Duration::from_secs(5),
            };
            let actual = read_upto(stream, expected.len(), wait).await;
            assert_eq!(
                String::from_utf8_lossy(&actual),
                String::from_utf8_lossy(expected),
                "{at}"
            );
            if expect_eof {
                let mut one = [0u8; 1];
                let end = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut one))
                    .await
                    .unwrap_or(Ok(1));
                assert!(matches!(end, Ok(0) | Err(_)), "{at}: server must close");
            }
            if step["upgrade"] == true {
                let Some(Stream::Plain(socket)) = conns[idx].take() else {
                    panic!("{at}: upgrade needs a plain stream")
                };
                conns[idx] = Some(Stream::Tls(Box::new(tls_client(socket).await)));
            }
        }
        // Nothing unrecorded may follow the last recorded byte.
        for (i, stream) in conns.iter_mut().enumerate() {
            if let Some(stream) = stream {
                let extra = read_upto(stream, 1, Duration::from_millis(200)).await;
                assert!(
                    extra.is_empty(),
                    "{name} conn {i}: unrecorded output {:?}",
                    String::from_utf8_lossy(&extra)
                );
            }
        }
        drop(conns);
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.send(true).unwrap();
        task.await.unwrap().unwrap();
        assert_effects(owner, session, &hashes, name).await;
    }
    assert!(ran > 0, "filter matched no recorded session");
}

#[tokio::test]
async fn recorded_plain_listener_sessions() {
    replay(|s| s["transport"] == "plain", "imap-plain").await
}
#[tokio::test]
async fn recorded_starttls_listener_sessions() {
    replay(|s| s["transport"] == "starttls", "imap-starttls").await
}
#[tokio::test]
async fn recorded_implicit_tls_listener_sessions() {
    replay(|s| s["transport"] == "tls", "imap-tls").await
}
