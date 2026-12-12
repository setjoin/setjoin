//! IMAP sign-in is staged. The gate can refuse before a password is
//! checked, and conditional access can deny an otherwise valid identity.
//! Check both the usable session and which durable observations each stage
//! is entitled to make.
use crate::common::{self, peer::*};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
use setjoin_imap::{Server, ThreatPolicy, WebhookPolicy};
use setjoin_threat::{Config, Gate, WorkerPools};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::watch;
use tokio_postgres::Client;

const USER: i64 = 9343011;
const EMAIL: &str = "alice@imap1.test";
const IP: &str = "127.0.0.1";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Scenario {
    Allow,
    Feed,
    Ip,
    Lockout,
    Rate,
    Policy,
    WrongPassword,
    ReturningDevice,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Method {
    Login,
    Plain,
    InitialResponse,
}

impl Scenario {
    async fn setup(self, owner: &Client, db: &Db) -> Server {
        let sql=match self{
            Self::Allow|Self::WrongPassword=>"",
            Self::Feed=>"INSERT INTO threat_feed_blocks(cidr,source) VALUES('127.0.0.1/32','authrt')",
            Self::Ip=>"INSERT INTO ip_rules(cidr,action,description) VALUES('127.0.0.1/32','block','authrt')",
            Self::Lockout=>"INSERT INTO auth_lockouts(lockout_key,locked_until) VALUES('user:alice@imap1.test',now()+interval '30 seconds')",
            Self::ReturningDevice=>"INSERT INTO device_registry(user_id,device_hash,user_agent,ip_prefix,country,auth_count) VALUES(9343011,encode(sha256('|127.0.0.0'::bytea),'hex'),'','127.0.0.0',NULL,1)",
            Self::Rate=>"INSERT INTO rate_limit_counters(key,count,window_start) VALUES('auth:imap:127.0.0.1',20,now())",
            Self::Policy=>r#"INSERT INTO conditional_access_policies(id,name,priority,state,scope_type,scope_target,conditions,actions) VALUES(9420420,'authrt',9420,'on','user','9343011','{}','{"action":"block"}')"#,
        };
        owner.batch_execute(sql).await.unwrap();
        let mut config = Config::default();
        for (k, v) in [
            ("geo_block", false),
            ("spray_detect", false),
            ("captcha", false),
            ("tarpit", false),
            ("threat_feed", true),
            ("rate_limit", self == Self::Rate),
            ("conditional_access", self == Self::Policy),
        ] {
            config.overrides.insert(format!("feature.{k}"), v);
        }
        let gate = Gate::load(
            common::app_pool(db),
            WorkerPools::from_dsn(db.worker_dsn()).unwrap(),
            config,
            None,
        )
        .await
        .unwrap();
        Server::new(
            common::tx_factory(db),
            ThreatPolicy::Enforced(gate),
            WebhookPolicy::Unwired,
        )
        .with_tls(common::tls_server())
    }

    async fn sign_in(self, peer: &mut Peer, method: Method) {
        let password = if self == Self::WrongPassword {
            "wrong"
        } else {
            "IMAP1-correct-password!"
        };
        let response = STANDARD.encode(format!("\0{EMAIL}\0{password}"));
        match method {
            Method::Plain => {
                peer.send("a AUTHENTICATE PLAIN\r\n").await;
                peer.expect("SASL challenge", "+ ").await;
                peer.send(format!("{response}\r\n")).await;
            }
            // The server never advertised SASL-IR. Without a separate
            // continuation there must be no verification or login effects.
            Method::InitialResponse => {
                peer.send(format!("a AUTHENTICATE PLAIN {response}\r\n"))
                    .await;
                peer.expect("SASL challenge", "+ ").await;
                peer.quiet("waiting for continuation").await;
                return;
            }
            Method::Login => peer.send(format!("a LOGIN {EMAIL} {password}\r\n")).await,
        }
        let refusal = match self {
            Self::Allow | Self::ReturningDevice => None,
            Self::Ip | Self::Feed | Self::Lockout => {
                Some("NO Authentication temporarily unavailable")
            }
            Self::Rate => Some("NO Too many authentication attempts — try again later"),
            Self::Policy => Some("NO [conditional_access_blocked] Access blocked by policy"),
            Self::WrongPassword => Some(BAD_CREDENTIALS),
        };
        let reply = match refusal {
            Some(text) => format!("a {text}"),
            None if method == Method::Login => login("a"),
            None => success("a", "AUTHENTICATE"),
        };
        peer.expect("authenticate", &reply).await;
        peer.send("b SELECT INBOX\r\n").await;
        if refusal.is_some() {
            peer.expect("denied mailbox", &format!("b {NO_AUTH}")).await;
        } else {
            peer.expect_all("admitted mailbox", selected("b", false, 3, 1111, 7))
                .await;
        }
    }

    fn events(self) -> Vec<Value> {
        let event = |user: Option<i64>, name: &str, provider: &str| json!({"user":user,"event":name,"provider":provider,"email":EMAIL,"ip":IP});
        let successful = event(Some(USER), "login", "bcrypt");
        match self {
            Self::Allow | Self::ReturningDevice => vec![successful],
            Self::Ip | Self::Feed | Self::Lockout => vec![event(None, "login_failed", "threat")],
            Self::Rate => vec![event(None, "login_failed", "rate_limit")],
            Self::Policy => vec![
                successful,
                event(Some(USER), "login_failed", "conditional_access"),
            ],
            Self::WrongPassword => vec![event(None, "login_failed", "bcrypt")],
        }
    }

    async fn check(self, owner: &Client, method: Method, prior: &[Value]) {
        let completed = method != Method::InitialResponse;
        let success =
            completed && matches!(self, Self::Allow | Self::Policy | Self::ReturningDevice);
        let failure = completed && self == Self::WrongPassword;
        let existing = self == Self::ReturningDevice;

        let mut auth = prior.to_vec();
        if completed {
            auth.extend(self.events());
        }
        assert_eq!(common::events(owner).await, auth, "auth event order");
        let mut attempts = vec![];
        let mut signins = vec![];
        if success || failure {
            let user = success.then_some(USER);
            let outcome = if success { "success" } else { "failure" };
            attempts.push(json!({
                "target_username":EMAIL,"protocol":"imap","source_ip":IP,
                "outcome":outcome,"geo_country":"","failure_reason":null,"device_fingerprint":"|127.0.0.0"
            }));
            signins.push(json!({
                "user_id":user,"device_fingerprint":null,"device_name":null,"platform":null,
                "source_ip":IP,"location":null,"success":success,"fail_reason":null,
                "client":"imap","protocol":"imap","auth_method":"password","session_id":null,"correlation_id":null
            }));
        }
        check_rows(owner,"attempts","SELECT (to_jsonb(t)-'id'-'occurred_at')::text FROM auth_attempts t WHERE target_username='alice@imap1.test' ORDER BY id",attempts).await;
        check_rows(owner,"sign-ins","SELECT (to_jsonb(t)-'id'-'occurred_at')::text FROM login_events t WHERE user_id=9343011 OR (user_id IS NULL AND client='imap' AND source_ip='127.0.0.1') ORDER BY id",signins).await;

        let mut devices = vec![];
        let mut audit = vec![];
        if success {
            let device_hash = format!("{:x}", Sha256::digest(b"|127.0.0.0"));
            devices.push(json!({
                "user_id":USER,"device_hash":device_hash,"user_agent":"","ip_prefix":"127.0.0.0",
                "country":"","auth_count":if existing {2} else {1},"flagged":false,"trust_tier":"unknown",
                "device_fingerprint":null,"device_secret":null,"device_secret_key_id":null,"device_secret_enc":null
            }));
            // A known device with a NULL country does not become new (#296).
            if !existing {
                audit.push(json!({"user_id":USER,"source_ip":IP,"geo_country":null,"protocol":null,
                    "event_type":"device_new","device_id":null,"session_id":null,"metadata":{"device_hash":device_hash}}));
            }
        }
        check_rows(owner,"devices","SELECT (to_jsonb(t)-'id'-'first_seen'-'last_seen')::text FROM device_registry t WHERE user_id=9343011 ORDER BY device_hash",devices).await;
        check_rows(owner,"audit","SELECT (to_jsonb(t)-'id'-'occurred_at')::text FROM audit_log t WHERE user_id=9343011 AND event_type IN ('device_new','device_country_changed') ORDER BY id",audit).await;

        let mut keys = vec![];
        if failure {
            keys.extend(["ip:127.0.0.1", "ip_user:127.0.0.1:alice@imap1.test"]);
        }
        if failure || self == Self::Lockout {
            keys.push("user:alice@imap1.test");
        }
        let lockouts = keys.into_iter().map(|key| json!([key, 1, 0])).collect();
        check_rows(owner,"lockouts","SELECT jsonb_build_array(lockout_key,failed_count,escalation_level)::text FROM auth_lockouts WHERE lockout_key IN ('ip:127.0.0.1','user:alice@imap1.test','ip_user:127.0.0.1:alice@imap1.test') ORDER BY lockout_key",lockouts).await;
        let counters = if self == Self::Rate {
            vec![json!(20 + i32::from(completed))]
        } else {
            vec![]
        };
        check_rows(
            owner,
            "rate window",
            "SELECT count::text FROM rate_limit_counters WHERE key='auth:imap:127.0.0.1'",
            counters,
        )
        .await;
    }
}

async fn check_rows(owner: &Client, what: &str, sql: &str, expected: Vec<Value>) {
    let found: Vec<Value> = owner
        .query(sql, &[])
        .await
        .unwrap()
        .iter()
        .map(|row| serde_json::from_str(&row.get::<_, String>(0)).unwrap())
        .collect();
    assert_eq!(found, expected, "{what}");
}

async fn run(scenario: Scenario, method: Method) {
    let db = Db::for_case("imap-signin").unwrap();
    let owner = db.connect().await.unwrap();
    common::seed(&owner).await;
    let hashes = serde_json::from_str(include_str!("../oracle/password-hashes.json")).unwrap();
    owner
        .batch_execute(include_str!("../oracle/threat/reset.sql"))
        .await
        .unwrap();
    common::reset_fixture(&owner, &hashes).await;
    let server = scenario.setup(&owner, &db).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    let mut peer = Peer::connect(addr, "tls").await;
    scenario.sign_in(&mut peer, method).await;
    if method != Method::InitialResponse {
        if scenario == Scenario::Feed {
            scenario.check(&owner, method, &[]).await;
            assert_eq!(
                owner
                    .execute("DELETE FROM threat_feed_blocks WHERE source='authrt'", &[])
                    .await
                    .unwrap(),
                1
            );
            Scenario::Allow.sign_in(&mut peer, method).await;
        }
        peer.send("c LOGOUT\r\n").await;
        peer.expect("logout", "* BYE Logging out").await;
        peer.expect("logout", &success("c", "LOGOUT")).await;
        peer.eof("logout").await;
    }
    drop(peer);
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    if scenario == Scenario::Feed && method != Method::InitialResponse {
        Scenario::Allow
            .check(&owner, method, &Scenario::Feed.events())
            .await;
    } else {
        scenario.check(&owner, method, &[]).await;
    }
    owner
        .batch_execute(include_str!("../oracle/threat/reset.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
}

macro_rules! signin {
    ($case:ident, $login:ident, $plain:ident $(, $pending:ident)?) => {
        #[tokio::test]
        async fn $login(){run(Scenario::$case,Method::Login).await;}
        #[tokio::test]
        async fn $plain(){run(Scenario::$case,Method::Plain).await;}
        $(
        #[tokio::test]
        async fn $pending(){run(Scenario::$case,Method::InitialResponse).await;}
        )?
    }
}
signin!(Allow, login_allows, plain_allows, incomplete_allow);
signin!(
    Feed,
    login_respects_feed_updates,
    plain_respects_feed_updates,
    incomplete_feed
);
signin!(Ip, login_ip_rule, plain_ip_rule, incomplete_ip);
signin!(Lockout, login_lockout, plain_lockout, incomplete_lockout);
signin!(Rate, login_rate, plain_rate, incomplete_rate);
signin!(Policy, login_policy, plain_policy, incomplete_policy);
signin!(
    WrongPassword,
    login_wrong_password,
    plain_wrong_password,
    incomplete_wrong_password
);
signin!(
    ReturningDevice,
    login_known_device_null_country,
    plain_known_device_null_country
);
