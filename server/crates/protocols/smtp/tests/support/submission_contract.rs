//! A script supplies only input on the wire, including credentials and
//! fault injection. Each test declares the corresponding SMTP transaction.
use super::{fixture, gate, tx_factory, Peer, SERIAL};
use crate::auth_blobs;
use serde::Deserialize;
use setjoin_conformance::harness::Db;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, OnceLock},
};
use tokio::{net::TcpListener, sync::watch};

#[path = "submission_state.rs"]
mod state;
use state::{Expected, Hooks};

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    #[serde(default)]
    cert: bool,
    #[serde(default)]
    capture_blobs: bool,
    steps: Vec<Step>,
    setup_sql: Option<String>,
    teardown_sql: Option<String>,
    threat: Option<String>,
    per_user_max: Option<i64>,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Step {
    send: String,
    #[serde(default)]
    conn: u64,
    #[serde(default)]
    upgrade: bool,
    #[serde(default)]
    half_close: bool,
    repeat: Option<String>,
    count: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Login {
    Account,
    App,
    Refused(&'static str),
    Limit,
    Gate,
    Rate,
    Policy,
}
use Login::*;

#[derive(Clone, Copy, Debug)]
enum Message {
    Local,
    Alias,
    First,
    Second,
    Dots,
}
use Message::*;

#[derive(Clone, Copy, Debug)]
enum Exchange {
    Greeting,
    Ehlo,
    StartTls,
    Close,
    Reply(u16, &'static str),
    SignIn(Login),
    Delivered(Message),
    ManyRecipients,
}
use Exchange::*;

const OK: Exchange = Reply(250, "OK");
const SYNTAX: Exchange = Reply(501, "Syntax error");
const UNKNOWN: Exchange = Reply(500, "Command not recognized");
const BAD64: Exchange = Reply(501, "Invalid base64");
const NEED_TLS: Exchange = Reply(530, "Must issue STARTTLS first");
const NEED_AUTH: Exchange = Reply(530, "Authentication required");
const NEED_MAIL: Exchange = Reply(503, "Need MAIL before RCPT");
const DENIED: Exchange = Reply(553, "Envelope-from address not authorized for this user");
const SUBMIT: Exchange = Reply(354, "Start mail input; end with <CRLF>.<CRLF>");
const FAILED: Exchange = Reply(554, "5.3.0 Failed to send message");
const USERNAME: Exchange = Reply(334, "VXNlcm5hbWU6");
const PASSWORD: Exchange = Reply(334, "UGFzc3dvcmQ6");
const WRONG: Exchange = SignIn(Refused("alice"));
const AUTH: Exchange = SignIn(Account);
const BYE: Exchange = Reply(221, "Bye");
const TLS: [Exchange; 4] = [Greeting, Ehlo, StartTls, Ehlo];

fn session(commands: &[Exchange]) -> Vec<Exchange> {
    [&TLS[..], commands, &[BYE, Close]].concat()
}
fn transaction(outcome: Exchange) -> Vec<Exchange> {
    session(&[AUTH, OK, OK, SUBMIT, outcome, OK])
}

macro_rules! cases {
    ($($test:ident => $name:literal, $commands:expr;)+) => {
        fn scripts() -> &'static HashMap<String,Case> {
            static SCRIPTS:OnceLock<HashMap<String,Case>> = OnceLock::new();
            SCRIPTS.get_or_init(||{
                let cases:Vec<Case> = serde_json::from_str(include_str!("../../oracle/submission-requests.json")).unwrap();
                let declared=[$($name,)+];
                let expected=declared.into_iter().collect::<HashSet<_>>();
                assert_eq!(expected.len(),declared.len());
                assert_eq!(cases.len(),declared.len());
                assert_eq!(cases.iter().map(|c|c.name.as_str()).collect::<HashSet<_>>(),expected);
                cases.into_iter().map(|c|(c.name.clone(),c)).collect()
            })
        }
        $(#[tokio::test]
        async fn $test(){
            run(&scripts()[$name],$commands).await;
        })+
    };
}

cases! {
    no_certificate => "basic-commands-no-cert",vec![Greeting,OK,UNKNOWN,OK,Ehlo,OK,BYE,Close];
    command_bound => "command-line-too-long",vec![Greeting,Reply(500,"5.5.2 Line too long"),OK,BYE,Close];
    tls_unavailable => "starttls-unavailable",vec![Greeting,Ehlo,Reply(503,"STARTTLS not available"),Close];
    auth_needs_tls => "auth-before-starttls",vec![Greeting,Ehlo,NEED_TLS,Close];
    auth_without_certificate => "auth-without-certificate",vec![Greeting,Ehlo,NEED_TLS,Close];
    no_second_tls => "starttls-twice",[&TLS[..],&[Reply(503,"TLS already active"),Close]].concat();
    unauthenticated_envelope => "unauthenticated-envelope",session(&[NEED_AUTH,NEED_AUTH,NEED_AUTH]);
    plain_syntax_and_identities => "auth-failures",session(&[
        SYNTAX,Reply(504,"Mechanism not supported"),BAD64,
        Reply(334,""),BAD64,Reply(501,"Invalid PLAIN format"),
        Reply(501,"Authorization identity not supported"),AUTH,WRONG,
        SignIn(Refused("nobody")),SignIn(Refused("off")),SignIn(Refused("guest")),AUTH,AUTH
    ]);
    plain_continuation => "auth-plain-continuation",session(&[Reply(334,""),AUTH,OK]);
    // Malformed LOGIN stops at the username. A pipelined response to
    // a challenge the server never issued is an unrecognized command.
    login => "auth-login",session(&[USERNAME,PASSWORD,AUTH,USERNAME,Reply(501,"Invalid LOGIN response"),UNKNOWN,USERNAME,PASSWORD,WRONG]);
    app_password => "app-password",session(&[WRONG,SignIn(App)]);
    sender_ownership => "envelope-authorization",session(&[
        AUTH,SYNTAX,DENIED,NEED_MAIL,OK,SYNTAX,Reply(503,"Need MAIL and RCPT before DATA"),
        OK,OK,NEED_MAIL,OK,DENIED
    ]);
    recipient_bound => "recipient-limit",session(&[AUTH,OK,ManyRecipients]);
    local => "send-local",session(&[AUTH,OK,OK,SUBMIT,Delivered(Local)]);
    sender_header => "send-external-sender-header",session(&[AUTH,OK,OK,OK,SUBMIT,Delivered(Alias)]);
    multiple_messages => "send-two-messages-one-connection",session(&[AUTH,OK,OK,SUBMIT,Delivered(First),OK,OK,SUBMIT,Delivered(Second)]);
    bare_lf => "data-framing-errors",[&TLS[..],&[AUTH,OK,OK,SUBMIT,Reply(500,"5.5.2 Bare LF not allowed"),Close]].concat();
    data_bound => "data-line-too-long",transaction(Reply(550,"Line too long: line 3 exceeds 998 characters (1100)"));
    truncated => "data-truncated",[&TLS[..],&[AUTH,OK,OK,SUBMIT,Reply(451,"Error reading message"),Close]].concat();
    dot_and_cr => "data-dot-stuffing-and-lone-cr",session(&[AUTH,OK,OK,SUBMIT,Delivered(Dots)]);
    mailbox_quota => "send-failure-BZ001-20",transaction(Reply(552,"5.2.2 Mailbox full"));
    other_bz001 => "send-failure-BZ001-21",transaction(FAILED);
    send_quota => "send-failure-BZ004-22",transaction(Reply(552,"5.2.2 Sending quota exceeded"));
    rejected_by_policy => "send-failure-BZ002-23",transaction(Reply(550,"5.7.1 Message rejected by policy"));
    no_such_user => "send-failure-BZ007-24",transaction(Reply(550,"5.1.1 Recipient address rejected: no such user"));
    missing_inbox => "send-failure-BZ008-25",transaction(Reply(451,"4.3.0 Temporary failure, please try again later"));
    bad_outcome => "send-failure-BZ081-26",transaction(FAILED);
    last_global => "send-failure-BZ099-27",transaction(FAILED);
    no_envelope => "send-failure-BZ301-28",transaction(FAILED);
    unmapped => "send-failure-BZ010-29",transaction(FAILED);
    internal => "send-failure-XX000-30",transaction(FAILED);
    connection_bound => "per-user-connection-limit",[&TLS[..],&[AUTH,OK],&TLS,&[SignIn(Limit),BYE,Close,BYE,Close]].concat();
    allow => "threat-allow",session(&[AUTH,OK]);
    bad_password => "threat-wrong_password",session(&[WRONG,NEED_AUTH]);
    blocked_feed => "threat-feed",session(&[SignIn(Gate),NEED_AUTH]);
    blocked_ip => "threat-ip",session(&[SignIn(Gate),NEED_AUTH]);
    lockout => "threat-lockout",session(&[SignIn(Gate),NEED_AUTH]);
    rate => "threat-rate",session(&[SignIn(Rate),NEED_AUTH]);
    policy => "threat-policy",session(&[SignIn(Policy),NEED_AUTH]);
    known_device => "threat-device_country_null",session(&[AUTH,OK]);
    allowed_app => "threat-app-password-allow",session(&[SignIn(App)]);
    multiple_failures => "threat-tarpit-spray",session(&[WRONG;4]);
}

async fn run(case: &Case, commands: Vec<Exchange>) {
    let _serial = SERIAL.lock().await;
    assert_eq!(case.steps.len(), commands.len(), "{}", case.name);
    let db = Db::for_case("smtp-submission").expect("requires test database");
    let owner = db.connect().await.unwrap();
    let cleanup = include_str!("../../oracle/submission-cleanup.sql");
    owner.batch_execute(cleanup).await.unwrap();
    owner
        .batch_execute(include_str!("../../oracle/submission-seed.sql"))
        .await
        .unwrap();
    if let Some(sql) = case.setup_sql.as_deref() {
        owner.batch_execute(sql).await.unwrap();
    }
    // The SQL account and IP counters use aligned 15- and 5-minute
    // windows. Avoid splitting a multi-login session across a reset.
    if commands.iter().filter(|x| matches!(x, SignIn(_))).count() > 1 {
        let time_left: i32 = owner
            .query_one(
                "SELECT 300-mod(floor(extract(epoch from now()))::bigint,300)::int",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        if time_left < 8 {
            tokio::time::sleep(std::time::Duration::from_secs(time_left as u64 + 1)).await;
        }
    }
    let blobs = Arc::new(auth_blobs::Blobs::default());
    let hooks = Arc::new(Hooks::default());
    let mut server = setjoin_smtp::Submission::new(
        setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).unwrap(),
    )
    .with_tx_factory(tx_factory(&db))
    .with_auth_webhooks(hooks.clone())
    .with_events(hooks.clone());
    if case.cert {
        server = server
            .with_starttls_files(fixture("server.pem"), fixture("server.p8"))
            .unwrap();
    }
    if let Some(kind) = case.threat.as_deref() {
        let sql = match kind {
            "feed" => "INSERT INTO threat_feed_blocks(cidr,source) VALUES('127.0.0.1/32','smtp5')",
            "ip" => "INSERT INTO ip_rules(cidr,action,description) VALUES('127.0.0.1/32','block','smtp5')",
            "lockout" => "INSERT INTO auth_lockouts(lockout_key,locked_until) VALUES('user:alice@smtp5.test',now()+interval '30 seconds')",
            "device_country_null" => "INSERT INTO device_registry(user_id,device_hash,user_agent,ip_prefix,country,auth_count) VALUES(9501011,encode(sha256('|127.0.0.0'::bytea),'hex'),'','127.0.0.0',NULL,1)",
            "rate" => "INSERT INTO rate_limit_counters(key,count,window_start) VALUES('auth:smtp:127.0.0.1',20,now())",
            "policy" => r#"INSERT INTO conditional_access_policies(id,name,priority,state,scope_type,scope_target,conditions,actions) VALUES(9501900,'smtp5',9501,'on','user','9501011','{}','{"action":"block"}')"#,
            "allow"|"wrong_password" => "",
            _=>panic!("unknown gate: {kind}"),
        };
        owner.batch_execute(sql).await.unwrap();
        server = server.with_threat_gate(gate(&db, kind).await);
    }
    if let Some(max) = case.per_user_max {
        server = server.with_per_user_max(max);
    }
    if case.capture_blobs {
        server = server.with_blob_store(blobs.clone());
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    let mut sockets: HashMap<u64, (Peer, bool)> = HashMap::new();
    let mut expected = Expected::default();
    for (step, exchange) in case.steps.iter().zip(commands) {
        if matches!(exchange, Greeting) {
            assert!(sockets
                .insert(step.conn, (Peer::connect(addr).await, false))
                .is_none());
        }
        let (mut peer, mut secured) = sockets.remove(&step.conn).unwrap();
        peer.send(step.send.as_bytes()).await;
        if step.half_close {
            peer.shutdown().await;
        }
        assert_eq!(step.upgrade, matches!(exchange, StartTls));
        assert_eq!(step.repeat.is_some(), matches!(exchange, ManyRecipients));
        match exchange {
            Greeting => peer.reply(220, "mailserver ESMTP submission ready").await,
            Ehlo => {
                peer.ehlo(if secured {
                    Some("AUTH LOGIN PLAIN")
                } else {
                    case.cert.then_some("STARTTLS")
                })
                .await
            }
            StartTls => {
                peer.reply(220, "Ready to start TLS").await;
                peer = peer.tls().await;
                secured = true;
            }
            Close => {
                peer.closed().await;
                continue;
            }
            Reply(code, text) => peer.reply(code, text).await,
            SignIn(outcome) => {
                let (code, text) = expected.login(outcome, case.threat.as_deref());
                peer.reply(code, text).await;
            }
            Delivered(message) => {
                expected.deliver(message, &step.send);
                peer.reply(250, "OK").await;
            }
            ManyRecipients => {
                assert_eq!(step.count, Some(1001));
                peer.send(step.repeat.as_deref().unwrap().repeat(1001).as_bytes())
                    .await;
                for _ in 0..1000 {
                    peer.reply(250, "OK").await;
                }
                peer.reply(452, "Too many recipients").await;
            }
        }
        sockets.insert(step.conn, (peer, secured));
    }
    assert!(sockets.is_empty());
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    expected.check(&owner, &hooks, &blobs).await;
    if let Some(sql) = case.teardown_sql.as_deref() {
        owner.batch_execute(sql).await.unwrap();
    }
    owner.batch_execute(cleanup).await.unwrap();
}

#[tokio::test]
async fn malformed_quota_hint_cannot_claim_a_full_mailbox() {
    for invalid in [
        r#"{"Type":"over_quota"}"#,
        r#"{"type":"other","type":"over_quota"}"#,
        r#"["over_quota"]"#,
    ] {
        let mut case = scripts()["send-failure-BZ001-20"].clone();
        let setup = case.setup_sql.as_mut().unwrap();
        assert!(setup.contains(r#"{"type":"over_quota"}"#));
        *setup = setup.replace(r#"{"type":"over_quota"}"#, invalid);
        run(&case, transaction(FAILED)).await;
    }
}
