//! Expected durable state and event order from the submission seed and
//! the mail, account, device and rate policies. No server parsing code.
use super::{
    Login::{self, *},
    Message::{self, *},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::future::BoxFuture;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Mutex};

const USER: i64 = 9501011;
const SENT: i64 = 9501021;
const INBOX: i64 = 9501022;
const ALICE: &str = "alice@smtp5.test";
const BOB: &str = "bob@smtp5.test";
const OUTSIDE: &str = "ext@example.org";
const IP: &str = "127.0.0.1";

#[derive(Default)]
pub(super) struct Hooks(Mutex<Vec<Value>>);
impl setjoin_smtp::submission::AuthWebhooks for Hooks {
    fn login<'a>(&'a self, email: &'a str, provider: &'a str, ip: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.0
                .lock()
                .unwrap()
                .push(json!(["login", email, provider, ip]));
        })
    }
    fn login_failed<'a>(
        &'a self,
        email: &'a str,
        provider: &'a str,
        ip: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.0
                .lock()
                .unwrap()
                .push(json!(["login_failed", email, provider, ip]));
        })
    }
}
impl setjoin_smtp::submission::SubmissionEvents for Hooks {
    fn sent<'a>(
        &'a self,
        user: i64,
        mailbox: i64,
        from: &'a str,
        to: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.0
                .lock()
                .unwrap()
                .push(json!(["sent", user, mailbox, from, to]));
        })
    }
}

#[derive(Default)]
pub(super) struct Expected {
    events: Vec<Value>,
    hooks: Vec<Value>,
    rate: BTreeMap<String, i32>,
    lockouts: BTreeMap<&'static str, i32>,
    attempts: Vec<Value>,
    signins: Vec<Value>,
    devices: Vec<Value>,
    audit: Vec<Value>,
    mailbox_audit: Vec<Value>,
    messages: Vec<Value>,
    queue: Vec<Value>,
    published: Vec<Value>,
    blobs: BTreeMap<String, Vec<u8>>,
}

impl Expected {
    pub(super) fn login(&mut self, verdict: Login, gate: Option<&str>) -> (u16, &'static str) {
        let username = match verdict {
            Refused(local) => local,
            _ => "alice",
        };
        let email = format!("{username}@smtp5.test");
        let event = |user: Option<i64>, name: &str, provider: &str, ip: Option<&str>| {
            json!({
                "user_id":user,"event":name,"provider":provider,"email":email,"ip":ip,"details":null
            })
        };
        if matches!(verdict, Gate | Rate) {
            let provider = if verdict == Rate {
                "rate_limit"
            } else {
                "threat"
            };
            self.events
                .push(event(None, "login_failed", provider, Some(IP)));
            if gate == Some("lockout") {
                self.lockouts.insert("user:alice@smtp5.test", 1);
            }
            if verdict == Rate {
                self.rate.insert("auth:smtp:127.0.0.1".into(), 21);
                return (
                    454,
                    "4.7.0 Too many authentication attempts, try again later",
                );
            }
            return (454, "4.7.0 Authentication temporarily unavailable");
        }

        for key in [format!("ip:{IP}"), format!("acct:{email}")] {
            *self.rate.entry(key).or_default() += 1;
        }
        let success = !matches!(verdict, Refused(_));
        let user = success.then_some(USER);
        let auth = if success { "login" } else { "login_failed" };
        let app = verdict == App;
        let provider = if app { "app_password" } else { "bcrypt" };
        self.events
            .push(event(user, auth, provider, (!app).then_some(IP)));
        self.hooks.push(json!([auth, email, provider, IP]));
        if let Some(kind) = gate {
            self.attempts
                .push(json!({"ip":IP,"target_username":email,"protocol":"smtp",
                "outcome":if success{"success"}else{"failure"},"geo_country":""}));
            self.signins.push(json!({
                "user_id":user,"device_fingerprint":null,"device_name":null,"platform":null,
                "source_ip":IP,"location":null,"success":success,"fail_reason":null,
                "client":"smtp","protocol":"smtp","auth_method":if app{"app_password"}else{"password"},
                "session_id":null,"correlation_id":null
            }));
            if success {
                let existing = kind == "device_country_null";
                self.devices
                    .push(json!({"user":USER,"ip_prefix":"127.0.0.0","country":"",
                    "auth_count": if existing{2}else{1}}));
                if !existing {
                    self.audit.push(json!({"user":USER,"event":"device_new"}));
                }
            } else {
                for key in [
                    "ip:127.0.0.1",
                    "ip_user:127.0.0.1:alice@smtp5.test",
                    "user:alice@smtp5.test",
                ] {
                    *self.lockouts.entry(key).or_default() += 1;
                }
            }
        }
        match verdict {
            Account | App => (235, "Authentication successful"),
            Refused(_) => (535, "Authentication failed"),
            Limit => (550, "Too many connections from this account"),
            Policy => {
                self.events.push(event(
                    Some(USER),
                    "login_failed",
                    "conditional_access",
                    Some(IP),
                ));
                (
                    535,
                    "5.7.0 Access blocked by policy: conditional_access_blocked",
                )
            }
            Gate | Rate => unreachable!(),
        }
    }

    pub(super) fn deliver(&mut self, message: Message, data: &str) {
        let (id, subject, body) = match message {
            Local => (1, "Hello Bob", "body text"),
            Alias => (
                2,
                "Via alias",
                "<b>x</b>\r\nContent-Disposition: attachment; filename=a",
            ),
            First => (3, "First", "body text"),
            Second => (4, "Second", "body text"),
            Encoded => (3, "Réunion 明天", "body text"),
            SmtpUtf8 => (4, "已确认 ✓", "body text"),
            Dots => (5, "dots", ".leading dot\r\nlone\rcr"),
        };
        let alias = matches!(message, Alias);
        let from = if alias { "alias@smtp5.test" } else { ALICE };
        let to = match message {
            Second | Alias => OUTSIDE,
            SmtpUtf8 => "金慧@example.org",
            _ => BOB,
        };
        let message_id = format!("<{id}@smtp5.test>");
        let mut raw = if let Some(chunk) = data.strip_prefix("BDAT ") {
            let (header, bytes) = chunk.split_once("\r\n").unwrap();
            assert_eq!(header, format!("{} LAST", bytes.len()));
            bytes.to_owned()
        } else {
            data.strip_suffix(".\r\n")
                .unwrap()
                .replace("\r\n..", "\r\n.")
        };
        if alias {
            raw.insert_str(0, "Sender: <alice@smtp5.test>\r\n");
            // Submission strips top-level Bcc: headers before hashing/storing.
            raw = raw.replace("Bcc: hidden@example.org\r\n", "");
        }
        let raw_ref = format!("blobs/{:x}", Sha256::digest(raw.as_bytes()));
        let addresses = |email| json!([{"email":email}]);
        let to_addrs = match message {
            Encoded => json!([{"email":to,"name":"Müller, Jo"}]),
            SmtpUtf8 => json!([{"email":to,"name":"金, 慧"}]),
            _ => addresses(to),
        };
        let mut row = json!({
            "mailbox_id":SENT,"message_id":message_id,"subject":subject,"from_addr":from,
            "from_name":"Alice A","to_addrs":to_addrs,
            "cc_addrs":if alias{addresses(BOB)}else{json!([])},
            // The alias script's Bcc header has no matching RCPT TO.
            "bcc_addrs":[],
            "in_reply_to":if alias{"<r@x>"}else{""},"body_text":body,"body_html":"",
            "size_bytes":raw.len(),"raw_ref":raw_ref,"has_attachments":alias,
            "is_draft":false,"is_read":true
        });
        self.messages.push(row.clone());
        if to != BOB {
            self.queue.push(
                json!({"message_id":message_id,"from_addr":from,"rcpt_addrs":[to],
                "raw_ref":raw_ref,"status":"pending","mailbox_id":SENT}),
            );
        }
        if to == BOB || alias {
            row["mailbox_id"] = json!(INBOX);
            row["is_read"] = json!(false);
            row["bcc_addrs"] = json!([]);
            self.messages.push(row);
        }
        // The envelope, not Bcc or other MIME headers, defines the events.
        let mut envelope = vec![to];
        if alias {
            envelope.push(BOB);
        }
        for (index, recipient) in envelope.into_iter().enumerate() {
            self.published.push(json!({"message_id":message_id,"event_type":"mail.sent","ordinal":(index+1).to_string(),
                "source":"mailserver/gateway","audience":"mailbox","state":"pending","subject_user_id":USER,
                "subject_mailbox_id":SENT,"payload":{"from":from,"to":recipient}}));
        }
        self.blobs.insert(raw_ref, raw.into_bytes());
    }

    pub(super) async fn check(
        mut self,
        owner: &tokio_postgres::Client,
        hooks: &Hooks,
        blobs: &crate::auth_blobs::Blobs,
    ) {
        let observed: String = owner
            .query_one(include_str!("../../oracle/submission-observe.sql"), &[])
            .await
            .unwrap()
            .get(0);
        let observed: Value = serde_json::from_str(&observed).unwrap();
        let rates: Vec<_> = self
            .rate
            .iter()
            .map(|(k, n)| json!({"key":k,"count":n}))
            .collect();
        let locks: Vec<_> = self
            .lockouts
            .iter()
            .map(|(k, n)| json!({"key":k,"failed_count":n,"escalation_level":0}))
            .collect();
        self.messages
            .sort_by_key(|r| r["mailbox_id"].as_i64().unwrap());
        let expected = [
            ("auth_events", self.events),
            ("rate", rates),
            ("lockouts", locks),
            ("attempts", self.attempts),
            ("signins", self.signins),
            ("devices", self.devices),
            ("audit", self.audit),
            ("mailbox_audit", self.mailbox_audit),
            ("messages", self.messages),
            ("queue", vec![]),
            ("hot_queue", self.queue),
            ("published", self.published),
        ];
        assert_eq!(observed.as_object().unwrap().len(), expected.len());
        for (key, rows) in expected {
            assert_eq!(observed[key], Value::Array(rows), "{key}");
        }
        assert_eq!(
            *hooks.0.lock().unwrap(),
            self.hooks,
            "ordered notifications"
        );
        let stored = blobs.0.lock().unwrap();
        assert_eq!(stored.len(), self.blobs.len());
        for (key, bytes) in self.blobs {
            assert_eq!(STANDARD.decode(&stored[&key]).unwrap(), bytes);
        }
    }
}
