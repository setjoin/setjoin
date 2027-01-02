//! Seed-derived mailbox counters, journals, notices and exact blob bytes.
//! Parse SMTP inputs with mailparse, independent of the server's MIME adapter.
use super::{Envelope, Group, Policy};
use crate::{
    auth_blobs::Blobs,
    session::{blob_key, imip, smime, Reply},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use mailparse::{MailAddr, MailHeaderMap, ParsedMail};
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
use setjoin_pg::workers::DirectListener;
use std::{collections::BTreeMap, time::Duration};
use tokio_postgres::Client;

async fn read(owner: &Client, sql: &str) -> Value {
    let raw: String = owner.query_one(sql, &[]).await.unwrap().get(0);
    serde_json::from_str(&raw).unwrap()
}

const MAIL: &str = include_str!("../../../oracle/observe.sql");
const FLAGS: &str = include_str!("../../../oracle/security-observe.sql");
const PIPELINE: &str = include_str!("../../../oracle/pipeline-observe.sql");
const CALENDAR: &str = include_str!("../../../oracle/imip-observe.sql");
const REPORTS: &str = include_str!("../../../oracle/auth-observe.sql");
const EVENTS: &str = r#"
SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.mailbox_id,x.message_id),'[]')::text
FROM (
  SELECT w.event_type,w.source,w.audience,w.subject_user_id,w.subject_mailbox_id AS mailbox_id,
         w.payload,w.state,m.message_id
  FROM webhook_publications w LEFT JOIN messages m
    ON m.mailbox_id=w.subject_mailbox_id AND w.event_id='mail-received-'||m.id
  WHERE w.subject_mailbox_id BETWEEN 9348021 AND 9348023 OR w.subject_user_id BETWEEN 9348011 AND 9348013
) x"#;

pub(super) struct State {
    mail: Value,
    flags: Value,
    pipeline: Value,
    calendar: Value,
    reports: Value,
    events: Vec<Value>,
    blobs: BTreeMap<String, Vec<u8>>,
    listener: DirectListener,
    notices: Vec<Value>,
    start: i64,
}

fn push(values: &mut Value, row: Value) {
    values.as_array_mut().unwrap().push(row);
}
fn bump(row: &mut Value, key: &str, count: i64) -> i64 {
    let n = row[key].as_i64().unwrap() + count;
    row[key] = json!(n);
    n
}
fn addresses(header: &str) -> Value {
    if header.is_empty() {
        return json!([]);
    }
    let mut list = vec![];
    for field in mailparse::addrparse(header).unwrap().iter() {
        let MailAddr::Single(a) = field else {
            panic!("unexpected address group")
        };
        let mut row = json!({"email":a.addr});
        if let Some(name) = a.display_name.as_ref() {
            row["name"] = json!(name);
        }
        list.push(row);
    }
    json!(list)
}
fn text(part: &ParsedMail<'_>) -> String {
    let body = part.get_body_raw().unwrap();
    if let Some(charset) = part.ctype.params.get("charset") {
        if !matches!(charset.to_ascii_lowercase().as_str(), "utf-8" | "us-ascii") {
            return part.get_body().unwrap().trim().to_owned();
        }
    }
    String::from_utf8(body)
        .ok()
        .filter(|s| !s.contains('\0'))
        .unwrap_or_default()
        .trim()
        .to_owned()
}
fn bodies(part: &ParsedMail<'_>) -> (String, String) {
    if !part.ctype.mimetype.starts_with("multipart/") {
        return (
            text(part),
            if part.ctype.mimetype == "text/html" {
                text(part)
            } else {
                String::new()
            },
        );
    }
    let first = |kind: &str| {
        part.parts()
            .skip(1)
            .find(|m| m.ctype.mimetype == kind)
            .map(text)
            .unwrap_or_default()
    };
    (first("text/plain"), first("text/html"))
}
fn sorted(mut rows: Vec<Value>) -> Vec<Value> {
    rows.sort_by_key(|v| {
        (
            v["mailbox_id"].as_i64(),
            v["name"].as_str().map(str::to_owned),
            v.to_string(),
        )
    });
    rows
}
fn compare(what: &str, actual: &Value, expected: &Value) {
    let actual = actual.as_array().unwrap();
    let expected = expected.as_array().unwrap();
    assert_eq!(actual.len(), expected.len(), "{what} row count");
    for (a, b) in sorted(actual.clone())
        .into_iter()
        .zip(sorted(expected.clone()))
    {
        if let Some(fields) = b.as_object() {
            assert_eq!(a.as_object().unwrap().len(), fields.len(), "{what} columns");
            for (key, value) in fields {
                if key == "spam_score" {
                    assert_eq!(
                        a[key].as_f64().unwrap(),
                        value.as_f64().unwrap(),
                        "{what}.spam_score"
                    );
                } else {
                    assert_eq!(a.get(key), Some(value), "{what}.{key}");
                }
            }
        } else {
            assert_eq!(a, b, "{what}");
        }
    }
}

impl State {
    pub(super) async fn seed(owner: &Client, db: &Db) -> Self {
        let listener = DirectListener::connect(&db.direct, "smtp_test_barrier")
            .await
            .unwrap();
        for mb in 9348021..=9348023 {
            for topic in ["tag", "calendar"] {
                listener.listen(&format!("{topic}:{mb}")).await.unwrap();
            }
        }
        let start = owner
            .query_one(
                "SELECT coalesce(max(id),0)::bigint FROM notify_intents",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        Self {
            mail: read(owner, MAIL).await,
            flags: read(owner, FLAGS).await,
            pipeline: read(owner, PIPELINE).await,
            calendar: read(owner, CALENDAR).await,
            reports: read(owner, REPORTS).await,
            events: vec![],
            blobs: BTreeMap::new(),
            listener,
            notices: vec![],
            start,
        }
    }

    pub(super) fn deliver(
        &mut self,
        raw: &[u8],
        indexed: &[u8],
        envelope: &Envelope,
        policy: Policy,
        audit: bool,
    ) {
        let key = blob_key(raw);
        if policy.uploaded {
            self.blobs.insert(key.clone(), raw.to_vec());
        }
        let msg = mailparse::parse_mail(indexed).unwrap();
        let header = |name| msg.headers.get_first_value(name).unwrap_or_default();
        let message_id = header("Message-Id");
        let from = addresses(&header("From"));
        if let Some(pct) = policy.report_pct {
            let domain = from[0]["email"]
                .as_str()
                .unwrap()
                .split_once('@')
                .unwrap()
                .1;
            let count = envelope.recipients.len() as i64;
            if !self
                .reports
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["domain"] == domain)
            {
                push(
                    &mut self.reports,
                    json!({
                        "domain":domain,"report_uri":"mailto:reports@smtp2.test","total_count":0,
                        "count_none":0,"count_fail":0,"count_pass":0,"count_temperror":0,"count_permperror":0,
                        "policy_domain":domain,"policy_pct":pct
                    }),
                );
            }
            let row = self
                .reports
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|r| r["domain"] == domain)
                .unwrap();
            bump(row, "total_count", count);
            bump(row, &format!("count_{}", policy.dmarc), count);
        }
        let smime = smime::metadata(
            policy.badge,
            &msg,
            from[0]["email"].as_str().unwrap(),
            &mut self.pipeline["harvest"],
        );
        let crypto = if policy.badge == smime::Badge::None {
            "none"
        } else {
            "smime-signed"
        };
        if !matches!(policy.status, Reply::Code(250, _)) {
            return;
        }
        assert!(!message_id.is_empty());
        imip::apply(
            policy.calendar,
            &mut self.calendar,
            &mut self.mail["journal"],
            &mut self.notices,
        );
        let display = from[0]["name"].as_str().unwrap_or("");
        let (plain, html) = if policy.unindexed {
            (String::new(), String::new())
        } else {
            bodies(&msg)
        };
        let symbols = if policy.symbols.is_empty() {
            Value::Null
        } else {
            json!(policy.symbols)
        };
        let location = if policy.score >= 5. { "Spam" } else { "Inbox" };
        let members = [
            "alice@smtp1.test".to_owned(),
            "bob@smtp1-other.test".to_owned(),
        ];
        let recipients: &[String] = match policy.group {
            Some(Group::Hold) => {
                let [to] = envelope.recipients.as_slice() else {
                    panic!("one post")
                };
                let params = json!({
                    "p_raw_ref":key,"p_message_id":message_id,"p_from_addr":from[0]["email"],
                    "p_from_name":display,"p_rcpt_addr":to,"p_to_addrs":addresses(&header("To")),
                    "p_cc_addrs":[],"p_bcc_addrs":[],"p_subject":header("Subject"),"p_in_reply_to":"",
                    "p_references_hdr":"","p_body_text":plain,"p_body_html":html,"p_size_bytes":raw.len(),
                    "p_has_attachments":false,"p_spf_result":"none","p_dkim_result":"none",
                    "p_dmarc_result":"none","p_spam_score":0.0,"p_spam_headers":null,
                    "p_vote_response":"","p_crypto_type":"none","p_is_external":false,
                    "p_sender_display_name":display,"p_is_name_spoof":false,"p_depth":0,"p_list_id":null,
                    "p_suppress_vacation":false,
                    "p_smime_status":null,"p_smime_signer_email":null,"p_smime_signer_cn":null,"p_smime_issuer_cn":null
                });
                push(
                    &mut self.pipeline["held"],
                    json!({
                        "group_id":9348041,"raw_ref":key,"envelope":{"mail_from":envelope.sender,"rcpt_to":to},
                        "params":params,"consumer_type":"mail.group_moderation","status":"pending",
                        "requester_user_id":null,"domain_id":9348001,"approver_kind":"user","approver_ref":9348011,
                        "payload":{"group_id":9348041,"sender":envelope.sender}
                    }),
                );
                return;
            }
            Some(Group::Fanout) => &members,
            None => &envelope.recipients,
        };
        for to in recipients {
            let mailbox = match to.to_ascii_lowercase().as_str() {
                "alice@smtp1.test" | "alias@smtp1.test" => 9348021,
                addr if addr.ends_with("@smtp1-catch.test") => 9348021,
                "bob@smtp1-other.test" => 9348022,
                _ => panic!("undeclared envelope recipient: {to}"),
            };
            push(
                &mut self.mail["messages"],
                json!({
                    "mailbox_id":mailbox,"message_id":message_id,"subject":header("Subject"),
                    "from_addr":from[0]["email"],"from_name":display,
                    "to_addrs":addresses(&header("To")),"cc_addrs":addresses(&header("Cc")),"bcc_addrs":addresses(&header("Bcc")),
                    "body_text":plain,"body_html":html,"size_bytes":raw.len(),"raw_ref":key,
                    "spf_result":policy.spf,"dkim_result":policy.dkim,"dmarc_result":policy.dmarc,
                    "spam_score":policy.score,"spam_headers":symbols,"crypto_type":crypto,
                    "is_read":false,"is_draft":false,"is_deleted":false
                }),
            );
            let mut flags = json!({"mailbox_id":mailbox,"message_id":message_id,
                "is_external":policy.external,"is_name_spoof":policy.spoof,
                "spam_score":policy.score,"spam_headers":symbols});
            flags
                .as_object_mut()
                .unwrap()
                .extend(smime.as_object().unwrap().clone());
            push(&mut self.flags, flags);
            if policy.quarantine.is_none() {
                push(
                    &mut self.pipeline["locations"],
                    json!({"mailbox_id":mailbox,"message_id":message_id,"name":location}),
                );
            }
            // Group expansion returns no direct-delivery fact, so neither
            // the webhook nor the direct wrapper's audit row is enrolled.
            if policy.group.is_none() {
                self.events.push(json!({"mailbox_id":mailbox,"message_id":message_id,"subject_user_id":mailbox-10,
                "event_type":"mail.received","source":"mailserver/gateway","audience":"mailbox",
                "state":"pending","payload":{"from":envelope.sender,"to":to}}));
                if audit {
                    push(
                        &mut self.mail["audit"],
                        json!({"mailbox_id":mailbox,"actor_user_id":null,"action":"message_delivered"}),
                    );
                }
                // The occurrence reducer commits after delivery. observe.sql
                // orders these independent audit records by insertion ID.
                if matches!(policy.calendar, imip::Change::Exclude) {
                    push(
                        &mut self.mail["audit"],
                        json!({"mailbox_id":mailbox,"actor_user_id":null,"action":"calendar_occurrence_cancelled"}),
                    );
                }
            }
            let mb = self.mail["mailboxes"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|m| m["id"] == mailbox)
                .unwrap();
            bump(mb, "used_bytes", raw.len() as i64);
            let state = bump(mb, "jmap_email_state", 1);
            bump(mb, "jmap_tag_state", 1);
            let tag = self.mail["tags"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|t| t["mailbox_id"] == mailbox && t["name"] == location)
                .unwrap();
            for key in ["jmap_state", "total_count", "unread_count"] {
                bump(tag, key, 1);
            }
            // deliver reserves a message UID, then the V296 membership
            // trigger allocates the UID visible through the location tag.
            bump(tag, "imap_uid_next", 2);
            if policy.external && location == "Inbox" {
                // A first external contact receives the additional Other label.
                let other = self.mail["tags"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|t| t["mailbox_id"] == mailbox && t["name"] == "Other")
                    .unwrap();
                for key in ["imap_uid_next", "jmap_state", "total_count", "unread_count"] {
                    bump(other, key, 1);
                }
            }
            push(
                &mut self.mail["journal"],
                json!({"mailbox_id":mailbox,"state_seq":state,"op":"created","datatype":"email"}),
            );
            self.notices.push(json!({"channel":format!("tag:{mailbox}"),
                "payload":{"event":"state_change","tag_id":location,"state":state}}));
            if let Some(reason) = policy.quarantine {
                self.quarantine(mailbox, &message_id, location, reason);
            }
        }
    }

    fn quarantine(&mut self, mailbox: i32, id: &str, location: &str, marker: &str) {
        let reason=match marker{
            "ClamAV:unavailable"=>"Malware scan unavailable — quarantined fail-closed (message never verified clean)".to_owned(),
            "MIME:unparseable"=>"MIME structure failed safe parsing — quarantined fail-closed (body never link-protect rewritten)".to_owned(),
            other=>format!("Virus detected: {other}"),
        };
        push(
            &mut self.pipeline["quarantine"],
            json!({"mailbox_id":mailbox,"message_id":id,
            "original_tag":location,"reason":reason,"reason_type":"virus","virus_name":marker}),
        );
        let mb = self.mail["mailboxes"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|m| m["id"] == mailbox)
            .unwrap();
        let state = bump(mb, "jmap_email_state", 1);
        bump(mb, "jmap_tag_state", 1);
        let tags = self.mail["tags"].as_array_mut().unwrap();
        let current = tags
            .iter_mut()
            .find(|t| t["mailbox_id"] == mailbox && t["name"] == location)
            .unwrap();
        bump(current, "jmap_state", 1);
        for key in ["total_count", "unread_count"] {
            bump(current, key, -1);
        }
        if !tags
            .iter()
            .any(|t| t["mailbox_id"] == mailbox && t["name"] == "Quarantined")
        {
            tags.push(
                json!({"mailbox_id":mailbox,"name":"Quarantined","total_count":0,
                "unread_count":0,"imap_uid_next":1,"jmap_state":0}),
            );
        }
        let target = tags
            .iter_mut()
            .find(|t| t["mailbox_id"] == mailbox && t["name"] == "Quarantined")
            .unwrap();
        for key in ["imap_uid_next", "jmap_state", "total_count", "unread_count"] {
            bump(target, key, 1);
        }
        push(
            &mut self.mail["journal"],
            json!({"mailbox_id":mailbox,"state_seq":state,"op":"updated","datatype":"email"}),
        );
        self.notices.push(json!({"channel":format!("tag:{mailbox}"),
            "payload":{"event":"state_change","tag_id":"Quarantined","state":state}}));
    }

    pub(super) async fn check(&mut self, owner: &Client, blobs: &Blobs) {
        {
            let actual = blobs.0.lock().unwrap();
            assert_eq!(actual.len(), self.blobs.len(), "raw object count");
            for (key, expected) in &self.blobs {
                let bytes = STANDARD
                    .decode(actual.get(key).expect("missing inbound raw object"))
                    .unwrap();
                assert_eq!(bytes, *expected, "original SMTP bytes");
            }
        }
        for (what, sql, expected) in [
            ("mail", MAIL, &self.mail),
            ("pipeline", PIPELINE, &self.pipeline),
            ("calendar", CALENDAR, &self.calendar),
        ] {
            let actual = read(owner, sql).await;
            for (key, rows) in expected.as_object().unwrap() {
                compare(&format!("{what}.{key}"), &actual[key], rows);
            }
        }
        compare("metadata", &read(owner, FLAGS).await, &self.flags);
        compare("dmarc reports", &read(owner, REPORTS).await, &self.reports);
        compare(
            "webhook publications",
            &read(owner, EVENTS).await,
            &json!(self.events),
        );
        self.notifications(owner).await;
    }

    async fn notifications(&mut self, owner: &Client) {
        // Standalone listeners have no drain worker. Publish the actual
        // intents one per transaction, then a barrier on the same connection.
        let rows=owner.query(
            "SELECT channel,payload FROM notify_intents WHERE id>$1 AND channel IN ('tag:9348021','tag:9348022','tag:9348023','calendar:9348021','calendar:9348022','calendar:9348023') ORDER BY id",
            &[&self.start]).await.unwrap();
        for row in rows {
            let channel: String = row.get(0);
            let payload: String = row.get(1);
            owner
                .execute("SELECT pg_notify($1,$2)", &[&channel, &payload])
                .await
                .unwrap();
        }
        owner
            .execute("SELECT pg_notify('smtp_test_barrier','done')", &[])
            .await
            .unwrap();
        let mut actual = vec![];
        loop {
            let notice = tokio::time::timeout(Duration::from_secs(5), self.listener.recv())
                .await
                .unwrap()
                .unwrap();
            if notice.channel() == "smtp_test_barrier" {
                break;
            }
            let mut payload: Value = serde_json::from_str(notice.payload()).unwrap();
            if let Some(id) = payload["tag_id"].as_i64() {
                let tag: String = owner
                    .query_one("SELECT name FROM tags WHERE id=$1", &[&id])
                    .await
                    .unwrap()
                    .get(0);
                payload["tag_id"] = json!(tag);
            }
            for (key, query) in [
                (
                    "event_id",
                    include_str!("../../../oracle/imip-event_id.sql"),
                ),
                (
                    "calendar_id",
                    include_str!("../../../oracle/imip-calendar_id.sql"),
                ),
            ] {
                if let Some(id) = payload[key].as_i64() {
                    let raw: String = owner.query_one(query, &[&id]).await.unwrap().get(0);
                    payload[key] = serde_json::from_str(&raw).unwrap();
                }
            }
            actual.push(json!({"channel":notice.channel(),"payload":payload}));
        }
        assert_eq!(
            sorted(actual),
            sorted(self.notices.clone()),
            "committed notifications"
        );
    }
}
