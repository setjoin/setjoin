//! Client-driven IMAP sessions. Each script is a list of writes, TLS
//! transitions and revocations. The client tracks its own capabilities,
//! selected mailbox and the credential effects required by the seed.
use crate::common::{self, peer::*};
use futures_util::FutureExt;
use serde_json::{json, Value};
use setjoin_imap::{ProtocolSessionRegistry, RevocationRow};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::sync::watch;

const REQUESTS: &str = include_str!("../oracle/requests.json");
const ALICE: &str = "alice@imap1.test";
const PRIVACY: &str = "NO [PRIVACYREQUIRED] Must issue STARTTLS first";
const DISABLED: &str = "NO IMAP access disabled for this account by policy";

#[derive(Default)]
struct State {
    starttls: bool,
    secure: bool,
    authenticated: bool,
    user: Option<i64>,
    selected: bool,
    closed: bool,
}

impl State {
    fn capabilities(&self) -> &'static str {
        if self.starttls && !self.secure {
            BEFORE_TLS
        } else if self.authenticated {
            AFTER_AUTH
        } else {
            BEFORE_AUTH
        }
    }

    fn select(&mut self, tag: &str, verb: &str, mailbox: &str) -> Vec<String> {
        if !self.authenticated {
            return vec![format!("{tag} {NO_AUTH}")];
        }
        let mut lines = vec![];
        if self.selected {
            lines.push(CLOSED.into());
        }
        // seed.sql pins nonzero counters but creates no message memberships.
        let folder = mailbox
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(mailbox);
        let meta = match folder {
            "Inbox" if self.user == Some(9343019) => Some((0, 1000, 1)),
            "Inbox" | "INBOX" | "inbox" => Some((0, 1111, 7)),
            "Sent" => Some((0, 2222, 1)),
            "[Gmail]/Trash" => Some((0, 3333, 9)),
            "Project" => Some((0, 4444, 12)),
            "Gap" => Some((0, 5555, 1)),
            "GinaPrivate" if self.user == Some(9343016) => Some((0, 7777, 2)),
            _ => None,
        };
        self.selected = meta.is_some();
        if let Some((count, validity, next)) = meta {
            lines.extend(selected(tag, verb == "EXAMINE", count, validity, next));
        } else {
            lines.push(format!("{tag} {NO_MAILBOX}"));
        }
        lines
    }
}

#[derive(Default)]
struct Effects {
    auth: Vec<Value>,
    used: std::collections::BTreeSet<&'static str>,
    logged: std::collections::BTreeSet<i64>,
    rehashed: Vec<i64>,
}

impl Effects {
    fn account(&mut self, email: &str, user: Option<i64>) {
        self.auth.push(
            json!({"user":user,"event":if user.is_some() {"login"}else{"login_failed"},
            "provider":"bcrypt","email":email,"ip":"127.0.0.1"}),
        );
        if user == Some(9343017) {
            self.rehashed.push(9343017);
        }
    }

    fn app(&mut self, email: &str, user: i64, name: &'static str) {
        self.auth.push(
            json!({"user":user,"event":"login","provider":"app_password","email":email,"ip":null}),
        );
        self.used.insert(name);
        self.logged.insert(user);
    }

    async fn check(&self, owner: &tokio_postgres::Client, hashes: &Value, name: &str) {
        assert_eq!(
            common::events(owner).await,
            self.auth,
            "{name} ordered audit"
        );
        let used:Vec<String>=owner.query(
            "SELECT name FROM app_passwords WHERE user_id BETWEEN 9343011 AND 9343019 AND last_used_at IS NOT NULL ORDER BY name",&[]).await.unwrap().iter().map(|r|r.get(0)).collect();
        assert_eq!(
            used,
            self.used.iter().copied().collect::<Vec<_>>(),
            "{name} token use"
        );
        let users=owner.query("SELECT id,last_login_at IS NOT NULL,password_hash FROM users WHERE id BETWEEN 9343011 AND 9343019 ORDER BY id",&[]).await.unwrap();
        assert_eq!(users.len(), 9);
        for row in users {
            let id: i64 = row.get(0);
            let key = match id {
                9343017 => "low",
                9343019 => "spaced",
                _ => "standard",
            };
            let hash: String = row.get(2);
            assert_eq!(
                row.get::<_, bool>(1),
                self.logged.contains(&id),
                "{name} login timestamp {id}"
            );
            assert_eq!(
                hash != hashes[key].as_str().unwrap(),
                self.rehashed.contains(&id),
                "{name} rehash {id}"
            );
            if self.rehashed.contains(&id) {
                assert!(hash.starts_with("$2a$10$"));
            }
        }
    }
}

fn login_result(name: &str, tag: &str, fx: &mut Effects) -> Option<&'static str> {
    const INVALID: &str = "BAD Invalid arguments";
    match (name, tag) {
        ("login-failures", "a1" | "a2" | "a9") => return Some("BAD Missing arguments"),
        ("login-triple-quoted", _)
        | ("login-argument-validation", "a1")
        | ("login-failures", "b1") => return Some(INVALID),
        ("login-failures", "a8") => {
            fx.account("erin@imap1.test", Some(9343015));
            return Some("NO Mailbox access unavailable");
        }
        ("login-failures", _) => {
            let email = match tag {
                "a3" => ALICE,
                "a4" => "nobody@imap1.test",
                "a5" => "Alice@imap1.test",
                "a6" => "dave@imap1.test",
                "a7" => "ivan@imap1.test",
                _ => panic!("unknown failed login {tag}"),
            };
            fx.account(email, None);
            return Some(BAD_CREDENTIALS);
        }
        ("login-denials", "a1") => {
            fx.account("bob@imap1.test", Some(9343012));
            return Some(DISABLED);
        }
        ("login-denials", "a3") => {
            fx.account("carol@imap1.test", Some(9343013));
            return Some("NO Mailbox access suspended");
        }
        ("login-denials", "a4") => fx.account("gina@imap1.test", Some(9343016)),
        ("app-passwords", "a1" | "a2" | "a3") => {
            fx.account(ALICE, None);
            return Some(BAD_CREDENTIALS);
        }
        ("app-passwords", "a4") => {
            fx.app("bob@imap1.test", 9343012, "bob");
            return Some(DISABLED);
        }
        ("app-passwords", "a5") => {
            fx.account("ivan@imap1.test", None);
            return Some(BAD_CREDENTIALS);
        }
        ("app-passwords", "a6") => fx.app("ALICE@imap1.test", 9343011, "valid"),
        ("select-after-app-password", _) => fx.app(ALICE, 9343011, "valid"),
        ("hash-upgrade", _) => fx.account("hank@imap1.test", Some(9343017)),
        ("login-argument-validation", "a2") => fx.account("jack@imap1.test", Some(9343019)),
        ("limit-per-user", "b1") => {
            fx.account(ALICE, Some(9343011));
            return Some("NO Too many connections from this account");
        }
        _ => fx.account(ALICE, Some(9343011)),
    }
    None
}

fn command(name: &str, line: &str, state: &mut State, fx: &mut Effects) -> Vec<String> {
    let Some((tag, rest)) = line.split_once(' ') else {
        return vec![format!("{line} BAD Command not understood")];
    };
    let (verb, args) = rest.split_once(' ').unwrap_or((rest, ""));
    let verb = verb.to_ascii_uppercase();
    let reply = match verb.as_str() {
        "CAPABILITY" => {
            return vec![
                format!("* CAPABILITY {}", state.capabilities()),
                success(tag, &verb),
            ]
        }
        "NAMESPACE" => {
            return vec![
                r#"* NAMESPACE (("" "/")) NIL NIL"#.into(),
                success(tag, &verb),
            ]
        }
        "ENABLE" if !state.authenticated => format!("{tag} {NO_AUTH}"),
        "NOOP" | "ID" | "LSUB" | "SUBSCRIBE" | "UNSUBSCRIBE" => success(tag, &verb),
        "BOGUS" => format!("{tag} BAD Command not implemented"),
        "STARTTLS" if state.secure => format!("{tag} BAD TLS is already active"),
        "STARTTLS" if state.authenticated => {
            format!("{tag} BAD STARTTLS is not permitted after authentication")
        }
        "STARTTLS" if !state.starttls => format!("{tag} NO STARTTLS not available"),
        "STARTTLS" => format!("{tag} OK Begin TLS negotiation now"),
        "SELECT" | "EXAMINE" => return state.select(tag, &verb, args),
        "UNSELECT" => {
            state.selected = false;
            return vec![CLOSED.into(), success(tag, &verb)];
        }
        "LOGOUT" => {
            state.closed = true;
            return vec!["* BYE Logging out".into(), success(tag, &verb)];
        }
        "LOGIN" if state.authenticated => format!("{tag} NO Already authenticated"),
        "AUTHENTICATE" if state.authenticated => format!("{tag} BAD Already authenticated"),
        "LOGIN" | "AUTHENTICATE" if state.capabilities() == BEFORE_TLS => {
            format!("{tag} {PRIVACY}")
        }
        "LOGIN" => {
            if let Some(denial) = login_result(name, tag, fx) {
                format!("{tag} {denial}")
            } else {
                state.authenticated = true;
                state.user = fx.auth.last().unwrap()["user"].as_i64();
                login(tag)
            }
        }
        "AUTHENTICATE" if args.is_empty() => format!("{tag} BAD mechanism required"),
        "AUTHENTICATE" if args.starts_with("XOAUTH2") => {
            format!("{tag} {PRIVACY}")
        }
        "AUTHENTICATE" => "+ ".into(),
        _ => panic!("unplanned command in {name}"),
    };
    vec![reply]
}

fn step_replies(
    name: &str,
    i: usize,
    step: &Value,
    state: &mut State,
    fx: &mut Effects,
) -> Vec<String> {
    let request = step["request"].as_str().unwrap();
    let until = step["until"].as_str().unwrap();
    match (name, i) {
        ("line-limit", 1) => {
            state.closed = true;
            return vec!["* BAD line too long".into()];
        }
        ("authenticate-continuation-line-limit", 1) => {
            state.closed = true;
            return vec!["a1 BAD Continuation line too long".into()];
        }
        ("tag-and-separator-validation", 1..=4) | ("greeting-and-session-commands", 14 | 15) => {
            return vec!["* BAD Invalid command".into()]
        }
        ("tag-and-separator-validation", 6) => {
            return vec![success("u3", "NOOP"), success("u4", "NOOP")]
        }
        ("authenticate-forms", 3) => return vec![format!("{until} BAD Authentication cancelled")],
        ("authenticate-forms", 5) => return vec![format!("{until} BAD Invalid base64")],
        ("authenticate-forms", 7) => return vec![format!("{until} BAD Invalid PLAIN credentials")],
        ("authenticate-forms", 9) => {
            fx.account(ALICE, None);
            return vec![format!("{until} {BAD_CREDENTIALS}")];
        }
        ("app-password-authenticate", 1)
        | ("authenticate-authzid-ignored", 1)
        | ("authenticate-forms", 11)
        | ("starttls-then-authenticate", 2) => {
            if name == "app-password-authenticate" {
                fx.app(ALICE, 9343011, "valid")
            } else {
                fx.account(ALICE, Some(9343011))
            }
            state.authenticated = true;
            state.user = Some(9343011);
            return vec![success(until, "AUTHENTICATE")];
        }
        _ => {}
    }
    let mut replies = vec![];
    for line in request.split("\r\n").filter(|s| !s.trim().is_empty()) {
        replies.extend(command(name, line, state, fx));
        // The TLS upgrade discards any pipelined cleartext after STARTTLS.
        if step["upgrade"] == true {
            break;
        }
    }
    replies
}

async fn exercise(
    db: &setjoin_conformance::harness::Db,
    owner: &tokio_postgres::Client,
    name: &str,
    session: &Value,
) {
    common::seed(owner).await;
    let hashes: Value =
        serde_json::from_str(include_str!("../oracle/password-hashes.json")).unwrap();
    common::reset_fixture(owner, &hashes).await;
    let registry = Arc::new(ProtocolSessionRegistry::default());
    let transport = session["transport"].as_str().unwrap();
    let mut server = common::server(db, transport);
    if let Some(max) = session["per_user_max"].as_i64() {
        server = server.with_per_user_max(max);
    }
    if session["registry"] == true {
        server = server.with_session_registry(registry.clone());
    }
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(server).serve(ln, rx));
    let mut fx = Effects::default();
    let mut peers: [Option<(Peer, State)>; 2] = [None, None];
    for (i, step) in session["steps"].as_array().unwrap().iter().enumerate() {
        let at = format!("{name} step {i}");
        if let Some(ms) = step["sleep_ms"].as_u64() {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
        if let Some(action) = step.get("action") {
            assert_eq!(action["kind"], "revoke_all");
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
        let (mut peer, mut state) = if let Some(pair) = peers[idx].take() {
            pair
        } else {
            (
                Peer::connect(addr, transport).await,
                State {
                    starttls: transport == "starttls",
                    secure: transport == "tls",
                    ..State::default()
                },
            )
        };
        let request = step["request"].as_str().unwrap();
        if !request.is_empty() {
            peer.send(request).await;
        }
        match step["until"].as_str().unwrap() {
            "none" => peer.quiet(&at).await,
            "*" if request.is_empty() => {} // Peer::connect checked the greeting.
            "eof" if request.is_empty() => state.closed = true,
            "eof" if name == "revoked-before-login" => {
                // The registry closes the socket before a success reply, but
                // the already completed credential check is still audited.
                fx.account(ALICE, Some(9343011));
                state.closed = true;
            }
            _ => {
                peer.expect_all(&at, step_replies(name, i, step, &mut state, &mut fx))
                    .await
            }
        }
        if state.closed {
            peer.eof(&at).await;
        }
        if step["upgrade"] == true {
            peer = peer.upgrade().await;
            state.secure = true;
        }
        peers[idx] = Some((peer, state));
    }
    for (mut peer, state) in peers.into_iter().flatten() {
        if !state.closed {
            peer.quiet(name).await;
        }
    }
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    fx.check(owner, &hashes, name).await;
}

async fn run(name: &str, session: Value) {
    let db = setjoin_conformance::harness::Db::for_case(name).expect("disposable PostgreSQL");
    let owner = db.connect().await.unwrap();
    let outcome = std::panic::AssertUnwindSafe(exercise(&db, &owner, name, &session))
        .catch_unwind()
        .await;
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
}

client_sessions! {
    greeting_and_session_commands => 18;
    unauthenticated_select => 4;
    login_failures => 10;
    login_success_forms => 5;
    login_triple_quoted => 2;
    login_argument_validation => 5;
    tag_and_separator_validation => 8;
    login_denials => 5;
    app_passwords => 7;
    app_password_authenticate => 3;
    authenticate_forms => 14;
    authenticate_authzid_ignored => 2;
    select_forms => 27;
    select_after_app_password => 3;
    hash_upgrade => 2;
    limit_per_user => 6;
    revocation => 6;
    revoked_before_login => 2;
    line_limit => 2;
    authenticate_continuation_line_limit => 2;
    pipelined => 2;
    plain_starttls_unavailable_after_auth => 2;
    starttls_flow => 13;
    starttls_pipelined_injection => 2;
    starttls_then_authenticate => 4;
    implicit_tls => 6;
}
