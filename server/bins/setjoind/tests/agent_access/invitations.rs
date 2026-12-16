//! #684/#724 and RFC 5546 §§3.2.2, 3.2.5. Human approval commits a meeting.
//! Only an invitation whose content was stored may enter the outbound queue.

use serde_json::{json, Value};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};

pub(super) struct Upload {
    pub key: String,
    pub body: bytes::Bytes,
    pub accept: oneshot::Sender<bool>,
}

pub(super) struct Flow<'a> {
    pub client: &'a reqwest::Client,
    pub base: &'a str,
    pub agent: &'a str,
    pub human: &'a str,
    pub owner: &'a tokio_postgres::Client,
    pub mailbox: i64,
    pub sender: &'a str,
    pub recipient: &'a str,
    pub uploads: &'a mut mpsc::UnboundedReceiver<Upload>,
}

impl Flow<'_> {
    async fn decide(&self, event: Value, decision: &str) -> Value {
        let stage = self
            .client
            .post(format!("{}/api/v1/agent/calendar/events", self.base))
            .bearer_auth(self.agent)
            .header("content-type", "application/json")
            .body(event.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(stage.status(), 202);
        let ticket: Value = stage.json().await.unwrap();
        let id = ticket["actionId"].as_str().unwrap();
        let confirmed = self
            .client
            .post(format!("{}/api/v1/agent/confirm/{id}", self.base))
            .bearer_auth(self.human)
            .header("content-type", "application/json")
            .header("sec-fetch-site", "same-origin")
            .body(json!({"decision": decision}).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(confirmed.status(), 200);
        let result: Value = confirmed.json().await.unwrap();
        assert!(result["resultSummary"].get("imipPayload").is_none());
        result
    }

    async fn queue(&self) -> Vec<(String, Vec<String>, String)> {
        self.owner
            .query(
                "SELECT message_id, rcpt_addrs, raw_ref FROM outbound_queue
                 WHERE from_addr = $1 AND raw_ref LIKE 'imip/%' ORDER BY id",
                &[&self.sender],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.get(0), row.get(1), row.get(2)))
            .collect()
    }

    async fn upload(&mut self, method: &str, uid: &str) -> Upload {
        let upload = timeout(Duration::from_secs(10), self.uploads.recv())
            .await
            .expect("missing invitation upload")
            .expect("bucket closed");
        let mime = std::str::from_utf8(&upload.body)
            .unwrap()
            .replace("\r\n ", "");
        assert!(mime.contains(&format!("\r\nMETHOD:{method}\r\n")));
        assert!(mime.contains(&format!("\r\nUID:{uid}\r\n")));
        upload
    }

    pub(super) async fn exercise(mut self, start: &str, end: &str) {
        let recipient = self.recipient;
        let create = |title: &str| {
            json!({
                "action": "create", "title": title, "start": start, "end": end,
                "attendees": [{"email": recipient, "name": "Bob"}]
            })
        };

        let declined = self.decide(create("Declined"), "reject").await;
        assert_eq!(declined["status"], "rejected");
        assert!(self.uploads.is_empty());
        assert!(self.queue().await.is_empty());

        let (_, failed_uid, failed) = self.approve_create(create("Unavailable storage")).await;
        failed.accept.send(false).unwrap();

        let (id, uid, request) = self.approve_create(create("Team Sync 724")).await;
        assert_ne!(uid, failed_uid);
        request.accept.send(true).unwrap();
        let mut queued = vec![(uid.clone(), vec![recipient.to_owned()], request.key)];
        self.wait_for_queue(&queued).await;

        let cancel = self
            .decide(json!({"action": "cancel", "eventId": id}), "approve")
            .await;
        assert_eq!(cancel["status"], "executed");
        let cancellation = self.upload("CANCEL", &uid).await;
        assert_eq!(self.queue().await, queued);
        cancellation.accept.send(true).unwrap();
        queued.push((uid, vec![recipient.to_owned()], cancellation.key));
        self.wait_for_queue(&queued).await;
        assert!(self.uploads.is_empty());
    }

    async fn approve_create(&mut self, event: Value) -> (String, String, Upload) {
        let title = event["title"].as_str().unwrap().to_owned();
        let result = self.decide(event, "approve").await;
        assert_eq!(result["status"], "executed");
        let id = result["resultSummary"]["eventId"].as_str().unwrap();
        // An independent connection must already see the approved meeting.
        let uid: String = self
            .owner
            .query_one(
                "SELECT e.uid FROM calendar_events e JOIN calendars c ON c.id = e.calendar_id
                 WHERE c.mailbox_id = $1 AND e.id = $2::text::bigint AND e.title = $3",
                &[&self.mailbox, &id, &title],
            )
            .await
            .unwrap()
            .get(0);
        let upload = self.upload("REQUEST", &uid).await;
        // No queue rows for the rejected meeting, a failed upload, or a PUT
        // still waiting on this test to send the storage response.
        assert!(self.queue().await.is_empty());
        (id.to_owned(), uid, upload)
    }

    async fn wait_for_queue(&self, expected: &[(String, Vec<String>, String)]) {
        timeout(Duration::from_secs(10), async {
            loop {
                let actual = self.queue().await;
                if actual.len() >= expected.len() {
                    assert_eq!(actual, expected);
                    return;
                }
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("invitation was stored but never queued");
    }
}
