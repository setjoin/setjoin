//! Live folder, transfer, APPEND and IDLE conversations. Compare complete
//! responses and all seven database projections for every script.
use crate::common::{self, mailbox::*, peer::*};
use futures_util::FutureExt;
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use tokio::sync::watch;
use tokio_postgres::Client;

const REQUESTS: &str = include_str!("../oracle/session-requests.json");
const CLEANUP: &str = include_str!("../oracle/session-cleanup.sql");

async fn check(owner: &Client, model: &Mailbox) {
    let queries: BTreeMap<String, String> =
        serde_json::from_str(include_str!("../oracle/session-observe.json")).unwrap();
    assert_eq!(queries.len(), 7);
    let mut observed = BTreeMap::new();
    for (key, query) in queries {
        let rows: Vec<Value> = projection(owner, &query, &[]).await;
        observed.insert(key, rows);
    }
    // A new database may start its sequence anywhere. Rank distinct generated
    // IDs once, including purged creations, then use that same identity in all
    // three projections. Reusing a source or swapping two copies must fail.
    let generated: BTreeSet<i64> = observed["journal"]
        .iter()
        .filter(|row| row["op"] == "created")
        .map(|row| row["entity"].as_i64().unwrap())
        .filter(|id| !(9345100..=9345199).contains(id))
        .collect();
    let ids: BTreeMap<_, _> = generated
        .into_iter()
        .enumerate()
        .map(|(i, id)| {
            assert!(id > 0);
            (id, -(i as i64 + 1))
        })
        .collect();
    for (key, mut actual) in observed {
        if matches!(key.as_str(), "messages" | "memberships" | "journal") {
            for row in &mut actual {
                if let Some(id) = ids.get(&row["entity"].as_i64().unwrap()) {
                    row["entity"] = json!(id);
                }
            }
        }
        let mut expected = match key.as_str() {
            "messages" => model.letters.values().map(|m| {
                let mut row = json!(m);
                row["entity"] = json!(m.id);
                row
            }).collect(),
            "tags" => model.folders.values().map(|f| json!(f)).collect(),
            "memberships" => model.memberships.iter().map(|m| json!({
                "entity":m.message_id,
                "message_id":model.letters[&m.message_id].message_id,
                "tag":model.folders[&m.tag_id].name,"is_primary":m.is_primary,"imap_uid":m.imap_uid,
                "added_by":m.added_by,
            })).collect(),
            "mailboxes" => model.accounts.values().map(|a| json!(a)).collect(),
            "journal" => model.journal.clone(),
            "orphans" => model.orphans.clone(),
            "audit" => model.audit.clone(),
            _ => panic!("unknown observation {key}"),
        };
        // Rows carry identifiers and state sequence numbers. Only the audit
        // requires implicit order. Avoid depending on the database collation.
        if key != "audit" {
            actual.sort_by_cached_key(Value::to_string);
            expected.sort_by_cached_key(Value::to_string);
        }
        for (i, (got, want)) in actual.iter().zip(&expected).enumerate() {
            assert_eq!(got, want, "{key} row {i}");
        }
        assert_eq!(actual.len(), expected.len(), "{key} row count");
    }
}

async fn fixture(owner: &Client, model: &mut Mailbox, action: &Value) {
    assert_eq!(action["kind"], "sql");
    let sql = action["sql"].as_str().unwrap();
    owner.batch_execute(sql).await.unwrap();
    if sql.contains("9345199") {
        model.inserted_fixture(owner, 9345199).await;
        return;
    }
    if sql.contains("9345101") {
        model.letters.get_mut(&9345101).unwrap().flags.is_deleted = true;
        return;
    }
    let account = model.account();
    let mut changed = 0;
    for f in model
        .folders
        .values_mut()
        .filter(|f| f.mailbox_id == account)
    {
        if sql.contains("imap_uid_validity=5000") && f.id < 0 {
            f.validity = 5000;
        } else if sql.contains("imap_uid_validity=0") && f.name == "Empty" {
            f.validity = 0;
            f.imap_uid_next = 0;
        } else if sql.contains("parent_id=NULL") && f.name == "Sub" {
            f.parent = None;
        } else if sql.contains("imap_name=''") && f.name == "Empty" {
            f.imap_name = Some(String::new());
        } else if sql.contains("SET imap_expose=FALSE")
            && (!sql.contains("name='Sub'") || f.name == "Sub")
        {
            f.imap_expose = false;
        } else if sql.contains("SET parent_id=(SELECT")
            && f.parent.is_none()
            && (!sql.contains("name IN") || matches!(f.name.as_str(), "Inbox" | "Sent"))
        {
            f.parent = Some("Project".into());
        } else {
            continue;
        }
        changed += 1;
    }
    assert!(changed > 0, "unhandled fixture action");
}

#[derive(Default)]
struct Connection {
    peer: Option<Peer>,
    actor: Option<i64>,
    folder: Option<i64>,
    read_only: bool,
    closed: bool,
    idle: Option<String>,
    literal: Option<(String, String, usize)>,
}

impl Connection {
    fn swap(&mut self, model: &mut Mailbox) {
        std::mem::swap(&mut self.actor, &mut model.actor);
        std::mem::swap(&mut self.folder, &mut model.folder);
        std::mem::swap(&mut self.read_only, &mut model.read_only);
        std::mem::swap(&mut self.closed, &mut model.closed);
    }

    fn command(&mut self, model: &mut Mailbox, line: &str) -> Vec<String> {
        if let Some(tag) = &self.idle {
            if line.len() + 2 > 65536 {
                let error = format!("{tag} BAD IDLE line too long");
                self.idle = None;
                return vec![error];
            }
            if line.trim_ascii().eq_ignore_ascii_case("DONE") {
                let reply = success(tag, "IDLE");
                self.idle = None;
                return vec![reply];
            }
            return vec![];
        }
        // A second DONE after IDLE completion is a standalone command line.
        let line = line.trim_matches(' ');
        if let Some(lines) = model.command(line) {
            return lines;
        }
        let Some((tag, rest)) = line.split_once(' ') else {
            return vec![format!("{line} BAD Command not understood")];
        };
        let (verb, args) = rest.split_once(' ').unwrap_or((rest, ""));
        let verb = verb.to_ascii_uppercase();
        let args = args.trim();
        let reply = match verb.as_str() {
            "LIST" | "STATUS" | "CREATE" | "DELETE" | "RENAME" => {
                return model.folder_command(tag, &verb, args)
            }
            "COPY" | "MOVE" => model.transfer(tag, &verb, args, false),
            "UID" => {
                let (verb, args) = args.split_once(' ').unwrap();
                model.transfer(tag, &verb.to_ascii_uppercase(), args, true)
            }
            "EXPUNGE" | "CLOSE" => model.purge(tag, &verb),
            "APPEND" if model.actor.is_none() => Err(NO_AUTH),
            "APPEND" if model.read_only => Err(READ_ONLY),
            "APPEND" => self.prompt(tag, args),
            "IDLE" if model.actor.is_none() => {
                Err("NO [AUTHENTICATIONREQUIRED] Authenticate before IDLE")
            }
            "IDLE" if !args.is_empty() => Err("BAD Invalid arguments"),
            "IDLE" => {
                self.idle = Some(tag.into());
                Ok(vec!["+ idling".into()])
            }
            "FOO" | "XYZZY" | "CHECK" | "GETQUOTA" | "SORT" | "THREAD" | "COMPRESS" => {
                Err("BAD Command not implemented")
            }
            _ => panic!("unexpected command {verb}"),
        };
        reply.unwrap_or_else(|reason| vec![format!("{tag} {reason}")])
    }

    fn prompt(&mut self, tag: &str, args: &str) -> Result<Vec<String>, &'static str> {
        let without_end = args.strip_suffix('}').ok_or("BAD Expected literal size")?;
        let (mailbox, n) = without_end
            .rsplit_once('{')
            .ok_or("BAD Invalid literal size")?;
        if n.len() > 10 || !n.bytes().all(|b| b.is_ascii_digit()) {
            return Err("BAD Invalid literal size");
        }
        let len = n
            .parse::<usize>()
            .ok()
            .filter(|v| (1..=50_000_000).contains(v))
            .ok_or("BAD Invalid literal size")?;
        if mailbox.trim().is_empty() {
            return Err("BAD mailbox required");
        }
        // The replay's destinations contain no spaces. Its only valid date
        // is the fixed date sent by the client in the APPEND forms case.
        let prefix = mailbox.trim();
        let (name, mut rest) = prefix.split_once(' ').unwrap_or((prefix, ""));
        if name.contains(['(', ')']) {
            return Err("BAD Invalid mailbox name");
        }
        if rest.contains(['(', ')']) {
            let (list, tail) = rest
                .strip_prefix('(')
                .and_then(|s| s.split_once(')'))
                .ok_or("BAD Invalid flag list")?;
            if list.contains('(') || tail.contains(['(', ')']) {
                return Err("BAD Invalid flag list");
            }
            rest = tail.trim_start();
        }
        if !rest.is_empty() && rest != r#""04-Mar-2025 10:20:30 +0000""# {
            return Err("BAD Invalid APPEND arguments");
        }
        self.literal = Some((tag.into(), mailbox.trim().into(), len));
        Ok(vec!["+ Ready for literal data".into()])
    }

    async fn step(&mut self, model: &mut Mailbox, at: &str, input: &Value) {
        self.swap(model);
        let bytes = input["request"].as_str().unwrap();
        let shutdown = input["shutdown"] == true;
        if model.closed {
            assert_eq!(bytes, "");
            self.peer.as_mut().unwrap().eof(at).await;
            self.swap(model);
            return;
        }
        self.peer.as_mut().unwrap().send(bytes).await;
        let lines = if let Some((tag, args, len)) = self.literal.take() {
            if shutdown {
                assert!(bytes.len() < len);
                self.peer.as_mut().unwrap().shutdown().await;
                model.closed = true;
                vec![format!("{tag} NO Failed to read message data")]
            } else {
                let body = bytes.strip_suffix("\r\n").unwrap();
                assert_eq!(body.len(), len);
                model
                    .append(&tag, &args, body)
                    .unwrap_or_else(|reason| vec![format!("{tag} {reason}")])
            }
        } else {
            assert!(!shutdown);
            bytes
                .strip_suffix("\r\n")
                .unwrap()
                .split("\r\n")
                .flat_map(|line| self.command(model, line))
                .collect::<Vec<_>>()
        };
        if lines.is_empty() {
            assert!(self.idle.is_some());
            self.peer.as_mut().unwrap().quiet(at).await;
        } else if lines[0].starts_with("* LIST ") {
            self.peer.as_mut().unwrap().expect_list(at, lines).await;
        } else {
            self.peer.as_mut().unwrap().expect_all(at, lines).await;
        }
        self.swap(model);
    }
}

async fn exercise(db: &Db, owner: &Client, name: &str, session: &Value) {
    common::serial().await;
    owner.batch_execute(CLEANUP).await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/session-seed.sql"))
        .await
        .unwrap();
    let mut model = Mailbox::seeded(owner, 9345021).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(common::server(db, "plain")).serve(listener, rx));
    let mut connections = [Connection::default(), Connection::default()];
    for (step_no, step) in session["steps"].as_array().unwrap().iter().enumerate() {
        let at = format!("{name} step {step_no}");
        let idx = step["conn"].as_u64().unwrap_or(0) as usize;
        let conn = &mut connections[idx];
        if let Some(action) = step.get("action") {
            assert!(conn.peer.is_some(), "{at} unexpected SQL setup");
            conn.swap(&mut model);
            fixture(owner, &mut model, action).await;
            conn.swap(&mut model);
            continue;
        }
        if conn.peer.is_none() {
            conn.peer = Some(Peer::connect(addr, "plain").await);
        }
        conn.step(&mut model, &at, step).await;
    }
    for conn in connections {
        if let Some(mut peer) = conn.peer {
            assert!(conn.literal.is_none());
            if conn.closed {
                peer.eof(name).await;
            } else {
                peer.quiet(name).await;
            }
        }
    }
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
    pre_auth_commands => 30;
    list_forms => 10;
    list_settings_subscribed_only => 4;
    list_settings_expose_all_empty_separator => 4;
    list_null_counts_and_parents => 10;
    status_forms => 27;
    expunge_and_close => 28;
    expunge_other_folder_and_project => 11;
    expunge_membership_uid => 7;
    create_delete_rename => 64;
    delete_and_rename_selected_folder => 18;
    copy_forms => 28;
    uid_copy_forms => 20;
    move_forms => 33;
    uid_move_forms => 17;
    copy_move_read_only_and_isolation => 25;
    copy_move_membership_uid => 18;
    copy_move_with_null_message_uid => 10;
    append_forms => 59;
    append_before_select_and_selected_elsewhere => 13;
    append_quota_and_isolation => 14;
    append_membership_uid => 11;
    idle_forms => 30;
    idle_eof_ends_session => 5;
    idle_line_limit => 4;
    list_all_parented_alice => 6;
    list_all_parented_dave => 6;
    list_all_parented_erin => 6;
    list_first_row_parented_then_null => 5;
    list_no_exposed_tags => 7;
    append_missing_literal_opener => 2;
    append_reversed_flag_parentheses => 3;
    append_short_literal_then_eof => 3;
    unsupported_commands => 17;
}
