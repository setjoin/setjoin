//! FETCH/SEARCH/STORE over a socket with a second mailbox as isolation control.
use crate::common::{self, mailbox::*, peer::*};
use futures_util::FutureExt;
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
use std::sync::Arc;
use tokio::sync::watch;
use tokio_postgres::Client;

const REQUESTS: &str = include_str!("../oracle/messages-requests.json");
const CLEANUP: &str = include_str!("../oracle/messages-cleanup.sql");

async fn check(owner: &Client, model: &Mailbox) {
    let rows: Vec<Value> = projection(
        owner,
        "SELECT id, message_id,is_read,is_flagged,is_answered,is_draft,is_deleted FROM messages
        WHERE mailbox_id BETWEEN 9344021 AND 9344029 ORDER BY id",
        &[],
    )
    .await;
    let letters = model
        .letters
        .values()
        .map(|m| {
            let mut row = json!(m.flags);
            row["id"] = json!(m.id);
            row["message_id"] = json!(m.message_id);
            row
        })
        .collect::<Vec<_>>();
    assert_eq!(rows, letters, "flags for both principals");
    let tags: Vec<Value> = projection(
        owner,
        "SELECT id,mailbox_id,name,total_count,unread_count,jmap_state,imap_uid_next FROM tags
        WHERE mailbox_id BETWEEN 9344021 AND 9344029 ORDER BY id",
        &[],
    )
    .await;
    let expected=model.folders.values().map(|f|json!({
        "id":f.id,"mailbox_id":f.mailbox_id,"name":f.name,"total_count":f.total_count,
        "unread_count":f.unread_count,"jmap_state":f.jmap_state,"imap_uid_next":f.imap_uid_next
    })).collect::<Vec<_>>();
    assert_eq!(tags, expected, "mailbox counters and tag states");
    let audit: Vec<Value> = projection(
        owner,
        "SELECT mailbox_id,actor_user_id,action,message_id FROM mailbox_audit_log
        WHERE mailbox_id BETWEEN 9344021 AND 9344029 ORDER BY id",
        &[],
    )
    .await;
    assert_eq!(audit, model.audit, "ordered mailbox audit");
}

async fn exercise(db: &Db, owner: &Client, name: &str, session: &Value) {
    common::serial().await;
    owner.batch_execute(CLEANUP).await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/messages-seed.sql"))
        .await
        .unwrap();
    let mut model = Mailbox::seeded(owner, 9344021).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(common::server(db, "plain")).serve(listener, rx));
    let mut peer = None;
    for (step_no, step) in session["steps"].as_array().unwrap().iter().enumerate() {
        let at = format!("{name} step {step_no}");
        if let Some(action) = step.get("action") {
            assert_eq!(action["kind"], "sql");
            let sql = action["sql"].as_str().unwrap();
            owner.batch_execute(sql).await.unwrap();
            if sql.contains("9344103") {
                model.inserted_fixture(owner, 9344103).await;
            } else if sql.contains("9344104") {
                model.inserted_fixture(owner, 9344104).await;
            } else {
                assert!(sql.contains("feature.imap_membership_uid") && peer.is_none());
            }
            continue;
        }
        if peer.is_none() {
            peer = Some(Peer::connect(addr, "plain").await);
        }
        let peer = peer.as_mut().unwrap();
        let request = step["request"].as_str().unwrap();
        peer.send(request).await;
        for line in request.strip_suffix("\r\n").unwrap().split("\r\n") {
            let reply = model
                .command(line)
                .unwrap_or_else(|| panic!("{at} missing contract"));
            peer.expect_all(&at, reply).await;
        }
    }
    let mut peer = peer.unwrap();
    if model.closed {
        peer.eof(name).await;
    } else {
        peer.quiet(name).await;
    }
    drop(peer);
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    check(owner, &model).await;
}

async fn run(name: &str, session: Value) {
    let db = Db::for_case(name).expect("disposable PostgreSQL");
    let owner = db.connect().await.unwrap();
    let outcome = std::panic::AssertUnwindSafe(exercise(&db, &owner, name, &session))
        .catch_unwind()
        .await;
    owner.batch_execute(CLEANUP).await.unwrap();
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
}

client_sessions! {
    fetch_before_select => 20;
    fetch_sequence_forms => 26;
    fetch_uid_forms => 16;
    fetch_other_tag => 9;
    search_flags_and_text => 37;
    search_header_keyword_unknown => 24;
    uid_search_forms => 12;
    store_relative_flags => 18;
    store_replace_and_silent => 18;
    store_deleted_flag => 15;
    uid_store_forms => 13;
    store_read_only_and_project => 13;
    cross_mailbox_isolation => 12;
    pipelined_and_mixed => 5;
    nullable_message_fields => 14;
    membership_uid_mode => 12;
}
