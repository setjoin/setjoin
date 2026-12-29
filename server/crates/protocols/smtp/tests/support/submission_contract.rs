//! A script supplies only input on the wire, including credentials and
//! fault injection. Each test declares the corresponding SMTP transaction.
use super::{fixture, gate, tx_factory, Peer, SERIAL};
use crate::{
    auth_blobs,
    commit::{commit_cut_proxy, CommitCut},
};
use futures_util::FutureExt;
use serde::Deserialize;
use setjoin_conformance::harness::Db;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, OnceLock},
};
use tokio::{net::TcpListener, sync::watch};

#[path = "submission_cleanup.rs"]
mod cleanup;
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
    Encoded,
    SmtpUtf8,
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
    Unconfirmed(CommitCut, Message),
    Held,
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
    run_with_post(case, commands, |_| Box::pin(async {})).await;
}

async fn run_with_post<F>(case: &Case, commands: Vec<Exchange>, post: F)
where
    F: for<'a> FnOnce(&'a tokio_postgres::Client) -> futures_util::future::BoxFuture<'a, ()>,
{
    let _serial = SERIAL.lock().await;
    assert_eq!(case.steps.len(), commands.len(), "{}", case.name);
    let db = Db::for_case("smtp-submission").expect("requires test database");
    let owner = db.connect().await.unwrap();
    run_with_post_locked(&owner, &db, case, commands, post).await;
}

async fn run_with_post_locked<F>(
    owner: &tokio_postgres::Client,
    db: &Db,
    case: &Case,
    commands: Vec<Exchange>,
    post: F,
) where
    F: for<'a> FnOnce(&'a tokio_postgres::Client) -> futures_util::future::BoxFuture<'a, ()>,
{
    assert_eq!(case.steps.len(), commands.len(), "{}", case.name);
    let cleanup = include_str!("../../oracle/submission-cleanup.sql");
    owner.batch_execute(cleanup).await.unwrap();
    owner
        .batch_execute(include_str!("../../oracle/submission-seed.sql"))
        .await
        .unwrap();
    if let Some(sql) = case.setup_sql.as_deref() {
        owner.batch_execute(sql).await.unwrap();
    }
    let outcome = std::panic::AssertUnwindSafe(async {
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
    let cut = commands.iter().find_map(|exchange| match exchange {
        Unconfirmed(cut, _) => Some(*cut),
        _ => None,
    });
    let (pool, proxy) = if let Some(cut) = cut {
        let (dsn, proxy) = commit_cut_proxy(db.worker_dsn(), cut).await;
        (
            setjoin_pg::WorkerPool::from_dsn(&dsn, 1).unwrap(),
            Some((cut, proxy)),
        )
    } else {
        (
            setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).unwrap(),
            None,
        )
    };
    let mut server = setjoin_smtp::Submission::new(pool)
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
    let before = crate::smtp_receipts(&owner, "submission").await;
    let mut submissions = 0;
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
                submissions += 1;
                expected.deliver(message, &step.send);
                peer.reply(250, "OK").await;
            }
            Unconfirmed(cut, message) => {
                if cut == CommitCut::AfterCommit {
                    submissions += 1;
                    expected.deliver(message, &step.send);
                }
                peer.reply(554, "5.3.0 Internal error").await;
            }
            Held => {
                peer.reply(250, "OK").await;
                submissions += 1;
                let row = owner
                    .query_one(
                        "SELECT payload->>'p_message_id' FROM approval_requests
                     WHERE requester_user_id=9501011 AND consumer_type='mail.external_send'
                       AND status='pending'",
                        &[],
                    )
                    .await
                    .unwrap();
                assert_eq!(row.get::<_, String>(0), "<2@smtp5.test>");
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
    if let Some((cut, proxy)) = proxy {
        assert_eq!(proxy.await.unwrap().unwrap(), cut);
    }
    let fresh = db.connect().await.unwrap();
    expected.check(&fresh, &hooks, &blobs).await;
    assert_eq!(
        crate::smtp_receipts(&fresh, "submission").await - before,
        submissions,
        "{}: each committed submission has exactly one receipt",
        case.name
    );
    post(&owner).await;
    })
    .catch_unwind()
    .await;
    let teardown_res = if let Some(sql) = case.teardown_sql.as_deref() {
        owner.batch_execute(sql).await
    } else {
        Ok(())
    };
    let cleanup_res = owner.batch_execute(cleanup).await;
    if let Err(payload) = outcome {
        if let Err(err) = &teardown_res {
            panic!("test panicked AND teardown SQL failed: {err}");
        }
        if let Err(err) = &cleanup_res {
            panic!("test panicked AND cleanup SQL failed: {err}");
        }
        std::panic::resume_unwind(payload);
    }
    teardown_res.unwrap();
    cleanup_res.unwrap();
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

#[tokio::test]
async fn international_subjects_and_recipients_round_trip_through_sent() {
    // RFC 2047 §6.2 drops only the whitespace between adjacent encoded words.
    // The next envelope uses SMTPUTF8 (RFC 6531) and native UTF-8 headers.
    let mut case = scripts()["send-two-messages-one-connection"].clone();
    case.steps[8].send = concat!(
        "From: alice@smtp5.test\r\n",
        "To: =?UTF-8?Q?M=C3=BC?=\r\n\t=?US-ASCII?Q?ller=2C_Jo?= <bob@smtp5.test>\r\n",
        "Subject: =?UTF-8?Q?R=C3=A9union_?=\r\n\t=?UTF-8?B?5piO5aSp?=\r\n",
        "Message-Id: <3@smtp5.test>\r\n",
        "Date: Fri, 02 Jan 2026 10:00:00 +0000\r\n\r\nbody text\r\n.\r\n"
    )
    .into();
    case.steps[9].send = "MAIL FROM:<alice@smtp5.test> SMTPUTF8\r\n".into();
    case.steps[10].send = "RCPT TO:<金慧@example.org>\r\n".into();
    case.steps[12].send = concat!(
        "From: alice@smtp5.test\r\n",
        "To: \"金, 慧\" <金慧@example.org>\r\n",
        "Subject: 已确认 ✓\r\n",
        "Message-Id: <4@smtp5.test>\r\n",
        "Date: Fri, 02 Jan 2026 10:00:00 +0000\r\n\r\nbody text\r\n.\r\n"
    )
    .into();
    run_with_post(
        &case,
        session(&[
            AUTH,
            OK,
            OK,
            SUBMIT,
            Delivered(Encoded),
            OK,
            OK,
            SUBMIT,
            Delivered(SmtpUtf8),
        ]),
        |db| {
            Box::pin(async move {
                let sent = db
                    .query_one(
                        "SELECT array_agg(m.subject ORDER BY m.message_id)
                         FROM messages m
                         JOIN message_tags mt ON mt.message_id=m.id AND mt.received_at=m.received_at
                         JOIN tags t ON t.id=mt.tag_id AND t.mailbox_id=m.mailbox_id
                         WHERE m.mailbox_id=9501021 AND t.name='Sent' AND t.exclusive_group='location'",
                        &[],
                    )
                    .await
                    .unwrap();
                assert_eq!(sent.get::<_, Vec<String>>(0), ["Réunion 明天", "已确认 ✓"]);
            })
        },
    )
    .await;
}

#[tokio::test]
async fn identical_submission_data_gets_a_distinct_receipt_each_time() {
    let mut case = scripts()["send-local"].clone();
    // Repeat the complete MAIL, RCPT, DATA and payload before QUIT.
    let envelope = case.steps[5..9].to_vec();
    case.steps.splice(9..9, envelope);
    run(
        &case,
        session(&[
            AUTH,
            OK,
            OK,
            SUBMIT,
            Delivered(Local),
            OK,
            OK,
            SUBMIT,
            Delivered(Local),
        ]),
    )
    .await;
}

#[tokio::test]
async fn local_submission_cleanup_removes_sender_and_recipient_uid_ledgers() {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("smtp-submission").expect("requires test database");
    let owner = db.connect().await.unwrap();
    run_with_post_locked(
        &owner,
        &db,
        &scripts()["send-local"],
        session(&[AUTH, OK, OK, SUBMIT, Delivered(Local)]),
        |owner| {
            Box::pin(async move {
                // V001 cascades UIDs through tags and retention through messages.
                // Keep the actual keys so a deleted parent cannot hide an orphan.
                owner
                    .batch_execute(
                        "CREATE TEMP TABLE smtp5_uid_keys AS
                         SELECT DISTINCT t.mailbox_id, t.id AS tag_id, l.message_id, l.received_at
                         FROM tags t JOIN imap_membership_uid_ledger l ON l.tag_id=t.id
                         JOIN messages m ON (m.id,m.received_at)=(l.message_id,l.received_at)
                             AND m.mailbox_id=t.mailbox_id
                         JOIN message_retention_tags r ON (r.message_id,r.received_at)=(m.id,m.received_at)
                         WHERE t.mailbox_id IN (9501021,9501022) AND m.message_id='<1@smtp5.test>'
                           AND r.policy_id=1 AND r.expires_at=m.received_at+interval '30 days'
                           AND r.expires_at>now()",
                    )
                    .await
                    .unwrap();
            })
        },
    )
    .await;

    let remaining = owner
        .query_one(
            "SELECT ARRAY(SELECT DISTINCT mailbox_id FROM pg_temp.smtp5_uid_keys ORDER BY mailbox_id),
                    (SELECT count(*) FROM tags WHERE id IN (SELECT tag_id FROM pg_temp.smtp5_uid_keys)),
                    (SELECT count(*) FROM imap_membership_uid_ledger
                      WHERE tag_id IN (SELECT tag_id FROM pg_temp.smtp5_uid_keys)),
                    (SELECT count(*) FROM message_retention_tags
                      WHERE (message_id,received_at) IN
                            (SELECT message_id,received_at FROM pg_temp.smtp5_uid_keys)),
                    (SELECT count(*) FROM push_intents WHERE mailbox_id IN (9501021,9501022))",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(remaining.get::<_, Vec<i64>>(0), [9501021, 9501022]);
    assert_eq!(remaining.get::<_, i64>(1), 0, "fixture tags survived");
    assert_eq!(remaining.get::<_, i64>(2), 0, "orphaned membership UIDs");
    assert_eq!(remaining.get::<_, i64>(3), 0, "orphaned retention tags");
    assert_eq!(
        remaining.get::<_, i64>(4),
        0,
        "fixture push intents survived"
    );
    owner
        .batch_execute(include_str!("../../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
}

#[tokio::test]
async fn lost_submission_commit_never_acknowledges_or_resubmits() {
    for (cut, binary) in [
        (CommitCut::BeforeCommit, false),
        (CommitCut::AfterCommit, false),
        (CommitCut::BeforeCommit, true),
        (CommitCut::AfterCommit, true),
    ] {
        let (mut case, commands) = if binary {
            let mut case = scripts()["send-external-sender-header"].clone();
            case.steps[5].send = "MAIL FROM:<alice@smtp5.test> BODY=BINARYMIME\r\n".into();
            let data = case.steps.remove(9).send;
            let raw = data.strip_suffix(".\r\n").unwrap();
            case.steps[8].send = format!("BDAT {} LAST\r\n{raw}", raw.len());
            (case, session(&[AUTH, OK, OK, OK, Unconfirmed(cut, Alias)]))
        } else {
            (
                scripts()["send-local"].clone(),
                session(&[AUTH, OK, OK, SUBMIT, Unconfirmed(cut, Local)]),
            )
        };
        let binary_rows = i64::from(binary && cut == CommitCut::AfterCommit);
        case.capture_blobs = cut == CommitCut::AfterCommit;
        // Sequence advancement survives the before-COMMIT disconnect. An
        // attempted replay must fail even if it too would have rolled back.
        case.setup_sql = Some(
            "
            CREATE SEQUENCE public.smtp36_commit_attempts;
            GRANT USAGE ON SEQUENCE public.smtp36_commit_attempts TO setjoin_worker;
            CREATE FUNCTION public.smtp36_count_commit() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN PERFORM nextval('public.smtp36_commit_attempts'); RETURN NEW; END $$;
            CREATE TRIGGER smtp36_count_commit BEFORE INSERT ON public.rust_operation_receipts
              FOR EACH ROW WHEN (NEW.family='smtp' AND NEW.command='submission')
              EXECUTE FUNCTION public.smtp36_count_commit();"
                .into(),
        );
        case.teardown_sql = Some(
            "
            DROP TRIGGER smtp36_count_commit ON public.rust_operation_receipts;
            DROP FUNCTION public.smtp36_count_commit();
            DROP SEQUENCE public.smtp36_commit_attempts;"
                .into(),
        );
        run_with_post(&case, commands, move |db| {
            Box::pin(async move {
                let row = db
                    .query_one(
                        "SELECT is_called AND last_value=1,
                           (SELECT count(*) FROM outbound_queue_hot q
                             WHERE q.mailbox_id=9501021 AND q.message_id='<2@smtp5.test>'
                               AND q.requires_binarymime AND EXISTS (
                                 SELECT FROM rust_operation_receipts r
                                 WHERE r.family='smtp' AND r.command='submission' AND r.xmin=q.xmin))
                         FROM public.smtp36_commit_attempts",
                        &[],
                    )
                    .await
                    .unwrap();
                assert!(row.get::<_, bool>(0), "ambiguous COMMIT must not replay");
                assert_eq!(row.get::<_, i64>(1), binary_rows);
            })
        })
        .await;
    }
}

#[tokio::test]
async fn suppressed_submission_receipt_rolls_back_send_and_publication() {
    let mut case = scripts()["send-local"].clone();
    case.capture_blobs = false;
    case.setup_sql = Some(crate::SUPPRESS_RECEIPT.into());
    case.teardown_sql = Some(crate::RESTORE_RECEIPT.into());
    run(
        &case,
        session(&[AUTH, OK, OK, SUBMIT, Reply(554, "5.3.0 Internal error")]),
    )
    .await;
}

const HOLD_DLP_TEARDOWN_RESTORE: &str = "
    DELETE FROM notify_intents
     WHERE channel = 'approval_created'
       AND (payload::jsonb->>'request_id')::bigint IN (
           SELECT id FROM approval_requests
            WHERE requester_user_id = 9501011 AND consumer_type = 'mail.external_send'
       );
    DELETE FROM approval_requests
     WHERE requester_user_id = 9501011 AND consumer_type = 'mail.external_send';
    DELETE FROM dlp_policies
     WHERE name IN ('smtp5-dlp-block','smtp5-dlp-att-block','smtp5-dlp-size-block');
    DELETE FROM approval_policies
     WHERE name IN ('smtp5-hold','smtp5-dlp-hold','smtp5-dlp-att-hold','smtp5-dlp-size-hold')
       AND consumer_type = 'mail.external_send';
    UPDATE feature_toggles ft SET enabled = oa.enabled FROM original_approval oa WHERE ft.key = oa.key;
    DROP TABLE IF EXISTS original_approval;
";

async fn assert_zero_held_approvals(owner: &tokio_postgres::Client) {
    let leaked: i32 = owner
        .query_one(
            "SELECT count(*)::int FROM approval_requests
              WHERE requester_user_id = 9501011 AND consumer_type = 'mail.external_send'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        leaked, 0,
        "blocked SMTP submission must create zero approval_requests (found {leaked})"
    );
}

#[tokio::test]
async fn moderation_hold_records_acceptance_without_sending() {
    let mut case = scripts()["send-external-sender-header"].clone();
    case.capture_blobs = false;
    case.setup_sql = Some(r#"
        CREATE TEMP TABLE original_approval AS SELECT enabled FROM feature_toggles WHERE key='approval.mail_external';
        UPDATE feature_toggles SET enabled=true WHERE key='approval.mail_external';
        INSERT INTO approval_policies(consumer_type,name,priority,conditions,requires_approval,approver_spec)
        VALUES ('mail.external_send','smtp5-hold',10,'{"external":true}',true,'{"kind":"named","user_id":9501012}');
    "#.into());
    case.teardown_sql = Some("
        DELETE FROM notify_intents
         WHERE channel = 'approval_created'
           AND (payload::jsonb->>'request_id')::bigint IN (
               SELECT id FROM approval_requests
                WHERE requester_user_id=9501011 AND consumer_type='mail.external_send'
           );
        DELETE FROM approval_requests WHERE requester_user_id=9501011 AND consumer_type='mail.external_send';
        DELETE FROM approval_policies WHERE name='smtp5-hold' AND consumer_type='mail.external_send';
        UPDATE feature_toggles SET enabled=(SELECT enabled FROM original_approval) WHERE key='approval.mail_external';
        DROP TABLE IF EXISTS original_approval;
    ".into());
    run(&case, session(&[AUTH, OK, OK, OK, SUBMIT, Held])).await;
}

#[tokio::test]
async fn moderation_hold_dlp_block_rejects_before_creating_approval_request() {
    let mut case = scripts()["send-external-sender-header"].clone();
    case.capture_blobs = false;
    case.setup_sql = Some(r#"
        CREATE TEMP TABLE original_approval AS SELECT key, enabled FROM feature_toggles WHERE key IN ('approval.mail_external','feature.dlp');
        UPDATE feature_toggles SET enabled=true WHERE key IN ('approval.mail_external','feature.dlp');
        INSERT INTO approval_policies(consumer_type,name,priority,conditions,requires_approval,approver_spec)
        VALUES ('mail.external_send','smtp5-dlp-hold',10,'{"external":true}',true,'{"kind":"named","user_id":9501012}');
        INSERT INTO dlp_policies(domain_id,name,enabled,priority,action,keywords,applies_to_all)
        SELECT domain_id,'smtp5-dlp-block',true,-10,'block',ARRAY['Via alias'],true
          FROM mailboxes WHERE user_id=9501011 AND is_primary;
    "#.into());
    case.teardown_sql = Some(HOLD_DLP_TEARDOWN_RESTORE.into());
    run_with_post(
        &case,
        session(&[
            AUTH,
            OK,
            OK,
            OK,
            SUBMIT,
            Reply(550, "5.7.1 Message rejected by policy"),
        ]),
        |owner| Box::pin(assert_zero_held_approvals(owner)),
    )
    .await;
}

#[tokio::test]
async fn moderation_hold_smtp_attachment_dlp_block_rejects_before_approval() {
    let mut case = scripts()["send-external-sender-header"].clone();
    case.capture_blobs = false;
    assert!(case.steps[9].send.contains("Message-Id: <2@smtp5.test>"));
    case.steps[9].send = concat!(
        "From: Alias <alias@smtp5.test>\r\n",
        "To: ext@example.org\r\n",
        "Subject: Clean MIME subject\r\n",
        "Message-Id: <att-block-843@smtp5.test>\r\n",
        "Date: Mon, 02 Jan 2026 10:00:00 +0000\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"b843\"\r\n",
        "\r\n",
        "--b843\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n\r\n",
        "Completely clean body text.\r\n",
        "--b843\r\n",
        "Content-Type: application/octet-stream\r\n",
        "Content-Disposition: attachment; filename=\"payload.exe\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "TVqQ\r\n",
        "--b843--\r\n",
        ".\r\n"
    )
    .into();
    case.setup_sql = Some(r#"
        CREATE TEMP TABLE original_approval AS SELECT key, enabled FROM feature_toggles WHERE key IN ('approval.mail_external','feature.dlp');
        UPDATE feature_toggles SET enabled=true WHERE key IN ('approval.mail_external','feature.dlp');
        INSERT INTO approval_policies(consumer_type,name,priority,conditions,requires_approval,approver_spec)
        VALUES ('mail.external_send','smtp5-dlp-att-hold',10,'{"external":true}',true,'{"kind":"named","user_id":9501012}');
        INSERT INTO dlp_policies(domain_id,name,enabled,priority,action,blocked_file_types,applies_to_all)
        SELECT domain_id,'smtp5-dlp-att-block',true,-10,'block',ARRAY['exe'],true
          FROM mailboxes WHERE user_id=9501011 AND is_primary;
    "#.into());
    case.teardown_sql = Some(HOLD_DLP_TEARDOWN_RESTORE.into());
    run_with_post(
        &case,
        session(&[
            AUTH,
            OK,
            OK,
            OK,
            SUBMIT,
            Reply(550, "5.7.1 Message rejected by policy"),
        ]),
        |owner| Box::pin(assert_zero_held_approvals(owner)),
    )
    .await;
}

#[tokio::test]
async fn moderation_hold_smtp_unnamed_oversized_attachment_dlp_block_rejects_before_approval() {
    let mut case = scripts()["send-external-sender-header"].clone();
    case.capture_blobs = false;
    assert!(case.steps[9].send.contains("Message-Id: <2@smtp5.test>"));
    case.steps[9].send = concat!(
        "From: Alias <alias@smtp5.test>\r\n",
        "To: ext@example.org\r\n",
        "Subject: Clean MIME subject\r\n",
        "Message-Id: <att-size-843@smtp5.test>\r\n",
        "Date: Mon, 02 Jan 2026 10:00:00 +0000\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"b843size\"\r\n",
        "\r\n",
        "--b843size\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n\r\n",
        "Clean body.\r\n",
        "--b843size\r\n",
        "Content-Type: application/octet-stream\r\n",
        "Content-Disposition: attachment\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "YWJjZGVmZ2hp\r\n",
        "--b843size--\r\n",
        ".\r\n"
    )
    .into();
    case.setup_sql = Some(r#"
        CREATE TEMP TABLE original_approval AS SELECT key, enabled FROM feature_toggles WHERE key IN ('approval.mail_external','feature.dlp');
        UPDATE feature_toggles SET enabled=true WHERE key IN ('approval.mail_external','feature.dlp');
        INSERT INTO approval_policies(consumer_type,name,priority,conditions,requires_approval,approver_spec)
        VALUES ('mail.external_send','smtp5-dlp-size-hold',10,'{"external":true}',true,'{"kind":"named","user_id":9501012}');
        INSERT INTO dlp_policies(domain_id,name,enabled,priority,action,max_attachment_size,applies_to_all)
        SELECT domain_id,'smtp5-dlp-size-block',true,-10,'block',5,true
          FROM mailboxes WHERE user_id=9501011 AND is_primary;
    "#.into());
    case.teardown_sql = Some(HOLD_DLP_TEARDOWN_RESTORE.into());
    run_with_post(
        &case,
        session(&[
            AUTH,
            OK,
            OK,
            OK,
            SUBMIT,
            Reply(550, "5.7.1 Message rejected by policy"),
        ]),
        |owner| Box::pin(assert_zero_held_approvals(owner)),
    )
    .await;
}

#[tokio::test]
async fn moderation_hold_teardown_commits_cleanup_on_assertion_failure() {
    use futures_util::FutureExt;

    let _serial = SERIAL.lock().await;
    let db = Db::for_case("smtp-submission").expect("requires test database");
    let before = {
        let owner = db.connect().await.unwrap();
        let rows = owner
            .query(
                "SELECT key, enabled FROM feature_toggles WHERE key IN ('approval.mail_external','feature.dlp') ORDER BY key",
                &[],
            )
            .await
            .unwrap();
        let max_intent_id: i64 = owner
            .query_one(
                "SELECT COALESCE(max(id), 0) FROM notify_intents WHERE channel = 'approval_created'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        (
            rows.into_iter()
                .map(|r| (r.get::<_, String>(0), r.get::<_, bool>(1)))
                .collect::<Vec<_>>(),
            max_intent_id,
        )
    };

    let mut case = scripts()["send-external-sender-header"].clone();
    case.capture_blobs = false;
    case.setup_sql = Some(r#"
        CREATE TEMP TABLE original_approval AS SELECT key, enabled FROM feature_toggles WHERE key IN ('approval.mail_external','feature.dlp');
        UPDATE feature_toggles SET enabled = NOT enabled WHERE key IN ('approval.mail_external','feature.dlp');
        UPDATE feature_toggles SET enabled = true WHERE key = 'approval.mail_external';
        INSERT INTO approval_policies(consumer_type,name,priority,conditions,requires_approval,approver_spec)
        VALUES ('mail.external_send','smtp5-dlp-hold',10,'{"external":true}',true,'{"kind":"named","user_id":9501012}');
        INSERT INTO dlp_policies(domain_id,name,enabled,priority,action,keywords,applies_to_all)
        SELECT domain_id,'smtp5-dlp-block',true,-10,'block',ARRAY['NEVER_MATCH_FAIL_TEST'],true
          FROM mailboxes WHERE user_id=9501011 AND is_primary;
    "#.into());
    case.teardown_sql = Some(HOLD_DLP_TEARDOWN_RESTORE.into());

    let locked_owner = db.connect().await.unwrap();
    let outcome = std::panic::AssertUnwindSafe(run_with_post_locked(
        &locked_owner,
        &db,
        &case,
        session(&[AUTH, OK, OK, OK, SUBMIT, Held]),
        |owner| Box::pin(assert_zero_held_approvals(owner)),
    ))
    .catch_unwind()
    .await;
    let payload = outcome
        .expect_err("deliberately held submission under zero-approval check must fail loudly");
    let msg = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied());
    if msg.is_none_or(|m| {
        !m.contains("blocked SMTP submission must create zero approval_requests (found 1)")
    }) {
        std::panic::resume_unwind(payload);
    }

    let owner = db.connect().await.unwrap();
    let reqs: i64 = owner
        .query_one(
            "SELECT count(*) FROM approval_requests WHERE requester_user_id=9501011 AND consumer_type='mail.external_send'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let dlp_cnt: i64 = owner
        .query_one(
            "SELECT count(*) FROM dlp_policies WHERE name='smtp5-dlp-block'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let app_cnt: i64 = owner
        .query_one(
            "SELECT count(*) FROM approval_policies WHERE name='smtp5-dlp-hold' AND consumer_type='mail.external_send'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let new_intents: i64 = owner
        .query_one(
            "SELECT count(*) FROM notify_intents WHERE channel='approval_created' AND id > $1",
            &[&before.1],
        )
        .await
        .unwrap()
        .get(0);
    let after_toggles = owner
        .query(
            "SELECT key, enabled FROM feature_toggles WHERE key IN ('approval.mail_external','feature.dlp') ORDER BY key",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.get::<_, String>(0), r.get::<_, bool>(1)))
        .collect::<Vec<_>>();

    assert_eq!(
        reqs, 0,
        "teardown must commit approval_requests cleanup on panic"
    );
    assert_eq!(
        dlp_cnt, 0,
        "teardown must commit dlp_policies cleanup on panic"
    );
    assert_eq!(
        app_cnt, 0,
        "teardown must commit approval_policies cleanup on panic"
    );
    assert_eq!(
        new_intents, 0,
        "teardown must commit notify_intents cleanup on panic"
    );
    assert_eq!(
        after_toggles, before.0,
        "teardown must commit feature_toggles restore on panic"
    );
}

#[tokio::test]
async fn moderation_hold_smtp_attachment_tightened_during_hold_rejects_replay() {
    let mut case = scripts()["send-external-sender-header"].clone();
    case.capture_blobs = false;
    assert!(case.steps[9].send.contains("Message-Id: <2@smtp5.test>"));
    case.steps[9].send = concat!(
        "From: Alias <alias@smtp5.test>\r\n",
        "To: ext@example.org\r\n",
        "Subject: Clean MIME subject\r\n",
        "Message-Id: <2@smtp5.test>\r\n",
        "Date: Mon, 02 Jan 2026 10:00:00 +0000\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"b843pdf\"\r\n",
        "\r\n",
        "--b843pdf\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n\r\n",
        "Clean body.\r\n",
        "--b843pdf\r\n",
        "Content-Type: application/octet-stream\r\n",
        "Content-Disposition: attachment; filename=\"report.pdf\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "JVBERi0xLjQ=\r\n",
        "--b843pdf--\r\n",
        ".\r\n"
    )
    .into();
    case.setup_sql = Some(r#"
        CREATE TEMP TABLE original_approval AS SELECT key, enabled FROM feature_toggles WHERE key IN ('approval.mail_external','feature.dlp');
        UPDATE feature_toggles SET enabled=true WHERE key IN ('approval.mail_external','feature.dlp');
        INSERT INTO approval_policies(consumer_type,name,priority,conditions,requires_approval,approver_spec)
        VALUES ('mail.external_send','smtp5-dlp-att-hold',10,'{"external":true}',true,'{"kind":"named","user_id":9501012}');
    "#.into());
    case.teardown_sql = Some("
        DELETE FROM notify_intents
         WHERE channel = 'approval_created'
           AND (payload::jsonb->>'request_id')::bigint IN (
               SELECT id FROM approval_requests
                WHERE requester_user_id=9501011 AND consumer_type='mail.external_send'
           );
        DELETE FROM approval_requests WHERE requester_user_id=9501011 AND consumer_type='mail.external_send';
        DELETE FROM dlp_policies WHERE name='smtp5-dlp-att-tightened';
        DELETE FROM approval_policies WHERE name='smtp5-dlp-att-hold' AND consumer_type='mail.external_send';
        UPDATE feature_toggles ft SET enabled=oa.enabled FROM original_approval oa WHERE ft.key=oa.key;
        DROP TABLE IF EXISTS original_approval;
    ".into());
    run_with_post(&case, session(&[AUTH, OK, OK, OK, SUBMIT, Held]), |owner| {
        Box::pin(async move {
            let req_id: i64 = owner
                .query_one(
                    "SELECT id FROM approval_requests WHERE requester_user_id=9501011 AND consumer_type='mail.external_send' AND status='pending'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            owner
                .batch_execute(
                    "INSERT INTO dlp_policies(domain_id,name,enabled,priority,action,blocked_file_types,applies_to_all)
                     SELECT domain_id,'smtp5-dlp-att-tightened',true,-10,'block',ARRAY['pdf'],true
                       FROM mailboxes WHERE user_id=9501011 AND is_primary;",
                )
                .await
                .unwrap();
            let err = owner
                .query_one(
                    "SELECT mail_external_approval_decide($1, 9501012, 'approve', 'tightened pdf')",
                    &[&req_id],
                )
                .await
                .expect_err("tightened attachment policy during hold must block approval replay");
            assert_eq!(err.as_db_error().map(|e| e.code().code()), Some("BZ005"));
            let status: String = owner
                .query_one(
                    "SELECT status FROM approval_requests WHERE id=$1",
                    &[&req_id],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(status, "pending", "failed DLP replay must preserve pending request");
        })
    })
    .await;
}

#[tokio::test]
async fn incomplete_submission_results_roll_back_real_sent_and_inbox_copies() {
    const TYPES: &str = "bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb";
    for result in [
        "SELECT NULL::bigint,NULL::bigint,NULL::bigint,NULL::boolean",
        "SELECT NULL::bigint,NULL::bigint,1::bigint,false",
        "SELECT NULL::bigint,NULL::bigint,NULL::bigint,true",
        "SELECT NULL::bigint,NULL::bigint,NULL::bigint,false FROM generate_series(1,2)",
        "SELECT NULL::bigint,NULL::bigint,NULL::bigint,false WHERE false",
    ] {
        let mut case = scripts()["send-local"].clone();
        case.capture_blobs = false;
        case.setup_sql = Some(format!("
            ALTER FUNCTION public.smtp_submission_send({TYPES}) RENAME TO smtp_test_valid_send;
            CREATE FUNCTION public.smtp_submission_send({TYPES})
            RETURNS TABLE(message_id bigint,subject_user_id bigint,subject_mailbox_id bigint,publication_enrolled boolean)
            LANGUAGE plpgsql AS $$ BEGIN
                PERFORM * FROM public.smtp_test_valid_send($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17);
                RETURN QUERY {result};
            END $$;
            REVOKE ALL ON FUNCTION public.smtp_submission_send({TYPES}) FROM PUBLIC, setjoin_app;
            GRANT EXECUTE ON FUNCTION public.smtp_submission_send({TYPES}) TO setjoin_worker;
        "));
        case.teardown_sql = Some(format!(
            "
            DROP FUNCTION public.smtp_submission_send({TYPES});
            ALTER FUNCTION public.smtp_test_valid_send({TYPES}) RENAME TO smtp_submission_send;
        "
        ));
        run(
            &case,
            session(&[AUTH, OK, OK, SUBMIT, Reply(554, "5.3.0 Internal error")]),
        )
        .await;
    }
}

// Reuse the script fixture's serialization and runtime principal factory.
// The fence scenarios use several DATA transactions on one signed session.
macro_rules! fence_cases {
    ($($test:ident => $check:ident;)+) => { $(
        #[tokio::test]
        async fn $test() {
            let _serial = SERIAL.lock().await;
            let db = Db::for_case(stringify!($test)).expect("requires test database");
            crate::submission_fence::run(
                &db, tx_factory(&db), crate::submission_fence::Check::$check,
            ).await;
        }
    )+ };
}
fence_cases! {
    smtp_signed_sender_recipient_replay_and_capacity => Signed;
    smtp_fence_rejects_invalid_or_missing_evidence => Refusals;
    smtp_fence_requires_independent_keys => MissingKeys;
    smtp_fence_append_and_recipient_quota_roll_back_every_copy => Rollback;
    smtp_fence_retry_budget_and_receipt_boundary => Retry;
    smtp_fence_hold_and_nonblocking_approval_replay => Approval;
    smtp_fence_alias_catchall_vacation_redirect_discard_and_group => Fanout;
    smtp_fence_delegated_sent_destinations => Delegation;
    smtp_submission_exact_remote_local_parts => RecipientCase;
    smtp_submission_delegated_alias_copy_and_release => SenderCopy;
    smtp_queue_survives_restart => Durability;
}
