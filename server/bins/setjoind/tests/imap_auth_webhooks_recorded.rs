//! Auth attempts reach the audit log and eligible subscribers in the gateway.
use crate::common::webhook_receiver::{self as hooks, Seen};
use crate::common::BoxError;
use crate::delivered::{self, Event};
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
use setjoin_imap::{Server, ThreatPolicy, WebhookPolicy};
use setjoind::imap_runtime::AuthEvents;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::watch,
};

const SESSIONS: [&str; 8] = [
    "login-failures",
    "login-success-forms",
    "login-argument-validation",
    "login-denials",
    "app-passwords",
    "app-password-authenticate",
    "authenticate-forms",
    "authenticate-authzid-ignored",
];

struct Attempt {
    local: &'static str,
    user: Option<i64>,
    provider: &'static str,
}
impl Attempt {
    fn email(&self) -> String {
        format!("{}@imap1.test", self.local)
    }
    fn event(&self) -> Event {
        let success = self.user.is_some();
        Event {
            id: None,
            source: "mailserver/auth",
            kind: if success {
                "auth.login"
            } else {
                "auth.login_failed"
            },
            data: json!({"ip":"127.0.0.1","email":self.email(),"provider":self.provider}),
            paths: if success {
                &["/auth"]
            } else {
                &["/auth", "/failed"]
            },
        }
    }
}

/// Authentication success precedes mailbox eligibility. A refused mailbox
/// can still have a successful password event. Syntax errors have no event.
fn expectations(name: &str) -> (&'static str, Vec<Attempt>) {
    let failed = |local| Attempt {
        local,
        user: None,
        provider: "bcrypt",
    };
    let accepted = |local, id| Attempt {
        local,
        user: Some(id),
        provider: "bcrypt",
    };
    let app = |local, id| Attempt {
        local,
        user: Some(id),
        provider: "app_password",
    };
    match name {
        "login-failures" => (
            "BAD BAD NO NO NO NO NO NO BAD BAD",
            vec![
                failed("alice"),
                failed("nobody"),
                failed("Alice"),
                failed("dave"),
                failed("ivan"),
                accepted("erin", 9343015),
            ],
        ),
        "login-success-forms" => ("OK NO OK OK BAD", vec![accepted("alice", 9343011)]),
        // Unsupported literal arguments are rejected before authentication.
        // Repeated spaces inside Jack's quoted password must survive parsing.
        "login-argument-validation" => ("BAD OK BAD BAD OK", vec![accepted("jack", 9343019)]),
        "login-denials" => (
            "NO NO NO OK OK",
            vec![
                accepted("bob", 9343012),
                accepted("carol", 9343013),
                accepted("gina", 9343016),
            ],
        ),
        "app-passwords" => (
            "NO NO NO NO NO OK OK",
            vec![
                failed("alice"),
                failed("alice"),
                failed("alice"),
                app("bob", 9343012),
                failed("ivan"),
                app("ALICE", 9343011),
            ],
        ),
        "app-password-authenticate" => ("+ OK OK", vec![app("alice", 9343011)]),
        "authenticate-forms" => (
            "BAD NO + BAD + BAD + BAD + NO + OK BAD NO",
            vec![failed("alice"), accepted("alice", 9343011)],
        ),
        "authenticate-authzid-ignored" => ("+ OK", vec![accepted("alice", 9343011)]),
        _ => panic!("missing session contract {name}"),
    }
}

async fn check_audit(owner: &tokio_postgres::Client, attempts: &[Attempt]) -> Result<(), BoxError> {
    let rows = owner
        .query(
            "SELECT user_id,event,provider,email,host(ip_address) FROM auth_event_log
        WHERE user_id BETWEEN 9343011 AND 9343019 OR email LIKE '%@imap1.test' ORDER BY id",
            &[],
        )
        .await?;
    assert_eq!(rows.len(), attempts.len(), "audit count");
    for (row, attempt) in rows.iter().zip(attempts) {
        assert_eq!(row.get::<_, Option<i64>>(0), attempt.user);
        assert_eq!(
            row.get::<_, &str>(1),
            if attempt.user.is_some() {
                "login"
            } else {
                "login_failed"
            }
        );
        assert_eq!(row.get::<_, &str>(2), attempt.provider);
        assert_eq!(row.get::<_, &str>(3), attempt.email());
        assert_eq!(
            row.get::<_, Option<&str>>(4),
            (attempt.provider == "bcrypt").then_some("127.0.0.1")
        );
    }
    Ok(())
}

async fn play(server: Server, session: &Value, status: &str) -> Result<(), BoxError> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    let mut stream = BufReader::new(TcpStream::connect(addr).await?);
    let mut greeting = String::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_line(&mut greeting)).await??;
    assert!(greeting.starts_with("* OK [CAPABILITY "));
    let steps = session["steps"].as_array().ok_or("missing session steps")?;
    assert_eq!(steps.len(), status.split_whitespace().count());
    for (index, (step, expected)) in steps.iter().zip(status.split_whitespace()).enumerate() {
        let request = step["request"].as_str().ok_or("missing request")?;
        stream.get_mut().write_all(request.as_bytes()).await?;
        let until = step["until"].as_str().ok_or("missing response tag")?;
        let after_login = session["name"] == "login-argument-validation";
        tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                let mut reply = String::new();
                let n = stream.read_line(&mut reply).await?;
                assert!(
                    n > 0 && reply.ends_with("\r\n"),
                    "missing complete IMAP reply"
                );
                if expected == "+" {
                    assert_eq!(reply, "+ \r\n");
                    break;
                }
                // AUTHENTICATE on an authenticated connection has no challenge.
                // The supplied continuation becomes an independent bad command.
                if after_login && index == 3 {
                    assert!(reply.contains(" BAD "));
                    break;
                }
                if reply.starts_with("* ") {
                    continue;
                }
                let mut pieces = reply.split_whitespace();
                assert_eq!(
                    pieces.next(),
                    Some(if after_login && index == 2 {
                        "a3"
                    } else {
                        until
                    })
                );
                assert_eq!(
                    pieces.next(),
                    Some(expected),
                    "{} step {}",
                    session["name"],
                    index + 1
                );
                break;
            }
            Ok::<(), std::io::Error>(())
        })
        .await??;
    }
    drop(stream);
    stop.send(true)?;
    tokio::time::timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn imap_auth_webhooks() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("imap-auth-webhooks") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let inputs =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/protocols/imap/oracle");
    let read = |name: &str| std::fs::read_to_string(inputs.join(name));
    owner.batch_execute(&read("cleanup.sql")?).await?;
    owner.batch_execute(&read("seed.sql")?).await?;
    let corpus: Value = serde_json::from_str(&read("requests.json")?)?;
    let hashes: Value = serde_json::from_str(&read("password-hashes.json")?)?;
    let seen: Seen = Seen::default();
    let hook = hooks::receiver(seen.clone()).await;
    let result = async {

        for name in SESSIONS {
            let session = corpus
                .as_array()
                .and_then(|all| all.iter().find(|s| s["name"] == name))
                .ok_or(format!("session {name} is not in the corpus"))?;
            owner.batch_execute(
                "DELETE FROM auth_event_log WHERE user_id BETWEEN 9343011 AND 9343019 OR email LIKE '%@imap1.test';
                 UPDATE app_passwords SET last_used_at = NULL WHERE user_id BETWEEN 9343011 AND 9343019;
                 UPDATE users SET last_login_at = NULL WHERE id BETWEEN 9343011 AND 9343019;",
            ).await?;
            for (id, key) in [(None, "standard"), (Some(9343017i64), "low"), (Some(9343019), "spaced")] {
                let hash = hashes[key].as_str().ok_or("hash")?;
                match id {
                    None => owner.execute("UPDATE users SET password_hash=$1 WHERE id BETWEEN 9343011 AND 9343019", &[&hash]).await?,
                    Some(id) => owner.execute("UPDATE users SET password_hash=$1 WHERE id=$2", &[&hash, &id]).await?,
                };
            }
            hooks::clear(&owner).await?;
            for (path, scope, active, types) in [
                ("/auth", "organization", true, r#"["auth.login","auth.login_failed"]"#),
                ("/failed", "organization", true, r#"["auth.login_failed"]"#),
                ("/self", "self", true, r#"["auth.login","auth.login_failed"]"#),
                ("/inactive", "organization", false, r#"["auth.login","auth.login_failed"]"#),
            ] {
                hooks::subscribe(&owner, 9343011, hook, path, types, scope, active).await?;
            }
            seen.lock().unwrap().clear();
            let dispatcher=hooks::unguarded(db.worker_dsn())?;
            let (status,attempts)=expectations(name);
                let app_pool = setjoin_pg::AppPool::from_dsn(
                    db.app_dsn(),
                    4,
                )
                .map_err(|e| e.to_string())?;
                let worker_pool = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)
                    .map_err(|e| e.to_string())?;
                let tx_factory = setjoin_authz::principals::TxFactory::without_listener(
                    app_pool,
                    Some(worker_pool.admin_pool()),
                );
                let server = Server::new(
                    tx_factory,
                    ThreatPolicy::Unwired,
                    WebhookPolicy::Wired(Arc::new(AuthEvents(dispatcher.clone()))),
                );
                assert!(server.webhooks_wired());
                play(server,session,status).await?;
                dispatcher.shutdown().await;
                check_audit(&owner,&attempts).await?;
                delivered::check(&owner,&seen,attempts.iter().map(Attempt::event).collect()).await?;
        }
        Ok::<(),BoxError>(())
    }.await;
    hooks::clear(&owner).await?;
    owner.batch_execute(&read("cleanup.sql")?).await?;
    result
}
