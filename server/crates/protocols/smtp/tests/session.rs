//! Loopback SMTP clients, including pipelining and denied DATA. Every
//! command is accounted for, even after the server refuses an envelope.
use crate::{
    auth_blobs::Blobs,
    smtp_peer::{fixture, Peer},
};
#[path = "support/inbound/arc.rs"]
mod arc;
#[path = "support/inbound/authentication.rs"]
mod authentication;
#[path = "support/inbound/commands.rs"]
mod commands;
#[path = "support/inbound/imip.rs"]
mod imip;
#[path = "support/inbound/links.rs"]
mod links;
#[path = "support/inbound/mail.rs"]
mod mail;
#[path = "support/inbound/rejections.rs"]
mod rejections;
#[path = "support/inbound/scanners.rs"]
mod scanners;
#[path = "support/inbound/scoring.rs"]
mod scoring;
#[path = "support/inbound/smime.rs"]
mod smime;
#[path = "support/inbound/warnings.rs"]
mod warnings;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch};
use tokio_postgres::Client;

pub(super) const CLEANUP: &str = include_str!("../oracle/cleanup.sql");
pub(super) const SEED: &str = include_str!("../oracle/seed.sql");
pub(super) static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Clone, Copy, Debug)]
pub(super) enum Reply {
    Code(u16, &'static str),
    Capabilities,
    End,
    Monitor(usize, Option<&'static str>),
}
use Reply::*;
pub(super) const HELLO: Reply = Code(220, "mailserver ESMTP");
pub(super) const OK: Reply = Code(250, "OK");
pub(super) const UNKNOWN: Reply = Code(500, "Command not recognized");
pub(super) const INVALID: Reply = Code(500, "5.5.2 Invalid command line");
pub(super) const WRONG_PHASE: Reply = Code(503, "Bad sequence of commands");
pub(super) const NO_RCPT: Reply = Code(503, "Need MAIL and RCPT before DATA");
pub(super) const READ: Reply = Code(354, "Start mail input; end with <CRLF>.<CRLF>");
pub(super) const BYE: Reply = Code(221, "Bye");

pub(super) fn cases(input: &str, names: &[&str]) -> Vec<Value> {
    assert!(!names.is_empty());
    let mut scripts: Vec<Value> = serde_json::from_str(input).unwrap();
    assert_eq!(scripts.len(), names.len());
    assert_eq!(names.iter().collect::<HashSet<_>>().len(), names.len());
    let mut by_name = scripts
        .drain(..)
        .map(|s| (s["name"].as_str().unwrap().to_owned(), s))
        .collect::<HashMap<_, _>>();
    names
        .iter()
        .map(|n| {
            by_name
                .remove(*n)
                .unwrap_or_else(|| panic!("missing script {n}"))
        })
        .collect()
}

pub(super) fn input(step: &Value) -> Vec<u8> {
    let mut bytes = step["send"]
        .as_str()
        .unwrap_or_default()
        .as_bytes()
        .to_vec();
    if let Some(encoded) = step["send_base64"].as_str() {
        bytes.extend(STANDARD.decode(encoded).unwrap());
    }
    bytes
}

pub(super) async fn empty_mailboxes(owner: &Client) {
    let raw: String = owner
        .query_one(include_str!("../oracle/observe.sql"), &[])
        .await
        .unwrap()
        .get(0);
    let state: Value = serde_json::from_str(&raw).unwrap();
    for key in ["messages", "audit", "journal"] {
        assert_eq!(state[key], json!([]), "{key}");
    }
    for query in [
        "SELECT count(*) FROM webhook_publications WHERE subject_mailbox_id BETWEEN 9348021 AND 9348023",
        "SELECT count(*) FROM notify_intents WHERE channel IN ('tag:9348021','tag:9348022','tag:9348023')"
    ] {
        assert_eq!(owner.query_one(query,&[]).await.unwrap().get::<_,i64>(0),0);
    }
    for mb in state["mailboxes"].as_array().unwrap() {
        assert_eq!(mb["used_bytes"], 0);
        assert_eq!(mb["jmap_email_state"], 0);
    }
}

async fn inbound_reducer_definition(owner: &Client) -> String {
    owner
        .query_one(
            "SELECT pg_get_functiondef('public.smtp_inbound_deliver_v2(jsonb,text,text)'::regprocedure)",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

pub(super) async fn conversation(case: &Value, script: Vec<Vec<Reply>>) {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("smtp-replies").expect("test database");
    let owner = db.connect().await.unwrap();
    owner.batch_execute(CLEANUP).await.unwrap();
    owner.batch_execute(SEED).await.unwrap();
    let before = crate::smtp_receipts(&owner, "inbound").await;
    let restore = if case["restore_reducer"] == true {
        Some(inbound_reducer_definition(&owner).await)
    } else {
        None
    };
    if let Some(sql) = case["setup_sql"].as_str() {
        owner.batch_execute(sql).await.unwrap();
    }
    let blobs = Arc::new(Blobs::default());
    let mut server = setjoin_smtp::Server::new()
        .with_tls_enforce(case["enforce"] == true)
        .with_greylisting(case["greylist"] == true)
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_blob_store(blobs.clone());
    if case["tls"] == true {
        server = server
            .with_tls_files(fixture("server.pem"), fixture("server.p8"))
            .unwrap();
    }
    if let Some(max) = case["max_conns"].as_u64() {
        server = server.with_max_connections(max as usize);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    use futures_util::FutureExt;
    let result=std::panic::AssertUnwindSafe(async {
    let steps=case["steps"].as_array().unwrap();
    assert_eq!(script.len(),steps.len(),"{}",case["name"]);
    let mut peers=HashMap::new();
    for (step,want) in steps.iter().zip(script) {
        let id=step["conn"].as_u64().unwrap_or(0);
        if let Some(ms)=step["wait_ms"].as_u64(){tokio::time::sleep(Duration::from_millis(ms)).await;}
        let mut peer=match peers.remove(&id){
            Some(p)=>p,
            None if case["tls"]==true=>Peer::connect(addr).await.tls().await,
            None=>Peer::connect(addr).await,
        };
        peer.send(&input(step)).await;
        if let Some(pattern)=step["repeat"].as_str(){
            let count=step["count"].as_u64().unwrap() as usize;
            let copies=(65536/pattern.len()).max(1);
            let chunk=pattern.repeat(copies);
            tokio::time::timeout(Duration::from_millis(step["timeout_ms"].as_u64().unwrap()),async{
                for _ in 0..count/copies{peer.send(chunk.as_bytes()).await;}
                peer.send(&chunk.as_bytes()[..(count%copies)*pattern.len()]).await;
            }).await.expect("repeated SMTP body stalled");
        }
        if step["half_close"]==true{peer.shutdown().await;}
        assert_eq!(step["observe"]==true,want.iter().any(|w| matches!(w,Monitor(..))));
        let mut open=true;
        for response in want {
            assert!(open);
            match response {
                Code(code,text)=>peer.reply(code,text).await,
                Capabilities=>peer.ehlo(None).await,
                End=>{peer.closed().await;open=false;}
                Monitor(count,phase)=>{
                    let raw:String=owner.query_one(include_str!("../oracle/monitor.sql"),&[]).await.unwrap().get(0);
                    let sessions:Vec<_>=phase.into_iter().map(|state|json!({"remote_ip":"127.0.0.1","state":state,"bytes_received":0})).collect();
                    assert_eq!(serde_json::from_str::<Value>(&raw).unwrap(),json!({"sessions":sessions,"counter":count}));
                }
            }
        }
        if open {peers.insert(id,peer);}
    }
    for (_,mut peer) in peers {peer.closed().await;}
    if restore.is_some() {
        // An upload may precede a rolled back transaction. Check the exact
        // unreferenced object and require no durable delivery below.
        let raw=input(&steps[steps.len()-3]);
        let expected=unstuff(&raw);
        let stored=blobs.0.lock().unwrap();
        assert_eq!(stored.len(),1);
        assert_eq!(STANDARD.decode(&stored[&blob_key(&expected)]).unwrap(),expected);
    }else{
        assert!(blobs.0.lock().unwrap().is_empty());
    }
    empty_mailboxes(&owner).await;
    assert_eq!(crate::smtp_receipts(&owner, "inbound").await, before);
    assert_eq!(owner.query_one("SELECT count(*) FROM smtp_sessions WHERE remote_ip='127.0.0.1'",&[]).await.unwrap().get::<_,i64>(0),0);
    let stored:String=owner.query_one(include_str!("../oracle/greylist-observe.sql"),&[]).await.unwrap().get(0);
    let grey=match case["name"].as_str().unwrap(){
        "fresh-triplet-repeats-defer"=>Some(0),
        "mature-triplet-repeats-increment"=>Some(2),
        _=>None,
    };
    let rows:Vec<_>=grey.into_iter().map(|count|json!({"ip":"127.0.0.1","sender":"sender@remote.test","recipient":"alice@smtp1.test","pass_count":count})).collect();
    assert_eq!(serde_json::from_str::<Value>(&stored).unwrap(),json!(rows));
    }).catch_unwind().await;
    let stopped = stop.send(true);
    let joined = task.await;
    if let Some(sql) = restore {
        owner.batch_execute(&sql).await.unwrap();
        assert_eq!(inbound_reducer_definition(&owner).await, sql);
    }
    if let Some(sql) = case["teardown_sql"].as_str() {
        owner.batch_execute(sql).await.unwrap();
    }
    owner.batch_execute(CLEANUP).await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
    stopped.unwrap();
    joined.unwrap().unwrap();
}

pub(super) fn one(replies: &[Reply]) -> Vec<Vec<Reply>> {
    replies.iter().map(|r| vec![*r]).collect()
}

#[tokio::test]
async fn malformed_envelope_and_header_text_never_commits() {
    let names = [
        "invalid-envelope-from",
        "invalid-recipient",
        "binary-data-fields",
        "nul-data-fields",
    ];
    for case in cases(include_str!("../oracle/bytes-requests.json"), &names) {
        let mut script = one(&[
            HELLO,
            Capabilities,
            OK,
            OK,
            READ,
            Code(554, "5.6.0 Invalid message headers"),
            BYE,
            End,
        ]);
        match case["name"].as_str().unwrap() {
            "invalid-envelope-from" => {
                script[2] = vec![INVALID];
                script[3] = vec![WRONG_PHASE];
                script[4] = vec![NO_RCPT];
            }
            "invalid-recipient" => {
                script[3] = vec![INVALID];
                script[4] = vec![NO_RCPT];
            }
            _ => {}
        }
        if matches!(script[4][0], Code(503, _)) {
            // No DATA was opened. The scripted message lines are unknown commands.
            script[5] = vec![UNKNOWN; 9];
        }
        conversation(&case, script).await;
    }
}

pub(super) fn unstuff(raw: &[u8]) -> Vec<u8> {
    let data = raw.strip_suffix(b".\r\n").expect("missing DATA terminator");
    assert!(data.is_empty() || data.ends_with(b"\r\n"));
    let mut result = vec![];
    for line in data.split_inclusive(|b| *b == b'\n') {
        let line = if result.is_empty() || result.ends_with(b"\r\n") {
            line.strip_prefix(b".").unwrap_or(line)
        } else {
            line
        };
        result.extend_from_slice(line);
    }
    result
}
pub(super) fn blob_key(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("inbound/{:x}", Sha256::digest(data))
}

#[tokio::test]
async fn enabled_link_protection_rewrites_and_delivers() {
    use links::{
        rewrite,
        Format::{Html, Nested, Plain},
        MALFORMED, PLAIN,
    };
    use mail::{group, ACCEPT};
    group(
        include_str!("../oracle/security-link-v2-requests.json"),
        &[
            ("link-plain-external", PLAIN),
            (
                "link-no-content-type",
                rewrite(Plain, &["https://external.test/no-type"]),
            ),
            (
                "link-html-all-attributes",
                rewrite(
                    Html,
                    &[
                        "https://external.test/base/",
                        "//external.test/bg",
                        "https://external.test/action?a=1&b=2",
                        "//external.test/pixel",
                        "https://external.test/lo",
                        "https://external.test/img,a.png",
                        "//external.test/b.png",
                        "https://external.test/post",
                        "https://external.test/submit",
                        "https://external.test/poster",
                        "https://external.test/movie",
                        "https://external.test/object",
                        "https://external.test/cite",
                    ],
                ),
            ),
            (
                "link-html-css",
                rewrite(
                    Html,
                    &[
                        "//external.test/x.css",
                        "https://external.test/bg",
                        "//external.test/pixel",
                    ],
                ),
            ),
            (
                "link-internal-and-lookalikes",
                rewrite(
                    Html,
                    &[
                        "https://smtp1.test.evil.test/",
                        "https://smtp1.test:8080@external.test/",
                        "https://external.test/link-protect?token=junk",
                        "//external.test/a",
                    ],
                ),
            ),
            ("link-no-external-keeps-bytes", ACCEPT),
            (
                "link-base64-text",
                rewrite(Plain, &["https://external.test/encoded?x=1&y=2"]),
            ),
            (
                "link-quoted-printable-text",
                rewrite(Plain, &["https://external.test/encoded?x=1&y=2"]),
            ),
            ("link-base64-html", MALFORMED),
            ("link-invalid-base64-condemned", MALFORMED),
            ("link-unknown-encoding-condemned", MALFORMED),
            ("link-calendar-untouched", links::UNINDEXED),
            ("link-binary-untouched", links::UNINDEXED),
            (
                "link-multipart-nested",
                rewrite(
                    Nested,
                    &["https://external.test/plain", "https://external.test/html"],
                ),
            ),
            ("link-missing-close-condemned", MALFORMED),
            ("link-ambiguous-boundary-condemned", MALFORMED),
            (
                "link-direct-recipient-has-zero-mailbox",
                rewrite(Plain, &["https://external.test/direct"]),
            ),
            (
                "link-version-zero-normalizes",
                rewrite(Plain, &["https://external.test/version1"]),
            ),
        ],
        true,
    )
    .await;
}
