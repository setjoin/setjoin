//! Peer-side expectations from the federation protocol, the outbound SQL
//! stimuli, and the documented federation_apply_* retention contracts.
//! No server encoder, parser, reducer or observed result supplies an answer.
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};

pub enum Reply {
    Frame(Value),
    Closed,
}

#[derive(Default)]
pub struct Contract {
    pending: BTreeMap<usize, VecDeque<Reply>>,
    inbox: Vec<Value>,
    chat: Vec<Value>,
    cursor: Option<i64>,
    ingress: u64,
    outbox: BTreeMap<String, Vec<Value>>,
    sent: i64,
    acked: i64,
    connected: bool,
}

const PEER: &str = "alpha.test";
const CHAT: &str = "application/x-setjoin-chat";

impl Contract {
    fn queue(&mut self, conn: usize, reply: Reply) {
        self.pending.entry(conn).or_default().push_back(reply);
    }

    pub fn next(&mut self, conn: usize) -> Reply {
        self.pending
            .get_mut(&conn)
            .and_then(VecDeque::pop_front)
            .expect("unexpected read step")
    }

    pub fn quiet(&self, conn: usize) {
        assert!(
            self.pending.get(&conn).is_none_or(VecDeque::is_empty),
            "missing read on connection {conn}"
        );
    }

    pub fn disconnect(&mut self, conn: usize) {
        self.quiet(conn);
        self.connected = false;
        self.sent = self.acked;
    }

    pub fn evict(&mut self, conn: usize) {
        self.queue(conn, Reply::Closed);
        self.connected = false;
    }

    // The four direct seed parameters are the data we expect to arrive at
    // the peer. The bulk case supplies the same 300 items by generate_series.
    pub fn sql(&mut self, sql: &str) {
        if let Some(values) = sql.strip_prefix("SELECT federation_enqueue('") {
            let mut fields = values.strip_suffix("'::jsonb)").unwrap().splitn(4, "','");
            let peer = fields.next().unwrap();
            let stanza = fields.next().unwrap();
            let content_type = fields.next().unwrap();
            let raw = fields.next().unwrap();
            self.enqueue(
                peer,
                stanza,
                content_type,
                serde_json::from_str(raw).unwrap(),
            );
        } else if sql.starts_with("SELECT count(federation_enqueue(") {
            assert!(sql.ends_with("FROM generate_series(1,300) g"));
            for i in 1..=300 {
                self.enqueue(PEER, &format!("w{i}"), CHAT, json!({"i":1}));
            }
        } else if sql.starts_with("SELECT app_notify('federation_allowlist_changed'") {
            self.evict(0);
        } else {
            assert!(
                sql.starts_with("UPDATE federation_allowlist")
                    || sql.starts_with("DELETE FROM federation_allowlist")
            );
        }
        if self.connected {
            self.drain();
        }
    }

    fn enqueue(&mut self, peer: &str, stanza: &str, content_type: &str, payload: Value) {
        let rows = self.outbox.entry(peer.into()).or_default();
        rows.push(json!({
            "peer_domain":peer, "peer_seq":rows.len()+1, "stanza_id":stanza,
            "content_type":content_type, "payload":payload, "acked":false
        }));
    }

    fn drain(&mut self) {
        if let Some(rows) = self.outbox.get(PEER) {
            let window = (self.acked + 256) as usize;
            for row in rows.iter().take(window).skip(self.sent as usize) {
                self.pending.entry(0).or_default().push_back(Reply::Frame(json!({
                    "kind":"msg", "stanzaId":row["stanza_id"],
                    "payload":{"peerSeq":row["peer_seq"],"contentType":row["content_type"],"payload":row["payload"]}
                })));
                self.sent += 1;
            }
        }
    }

    pub fn send(&mut self, name: &str, conn: usize, body: Option<&str>) {
        if name.starts_with("hs_")
            && !matches!(
                name,
                "hs_ok_ed25519_no_eku"
                    | "hs_ok_p256_server_client_eku"
                    | "hs_ok_rsa_email_eku_only"
                    | "hs_ok_whitespace_frame"
                    | "hs_row_room_scope_ok"
                    | "hs_hello_then_hello_again"
            )
        {
            // Wrong trust, wrong domain, disabled peer or malformed hello.
            self.evict(conn);
            return;
        }
        let Some(frame) = body.and_then(|body| serde_json::from_str::<Value>(body).ok()) else {
            self.evict(conn);
            return;
        };
        let payload = &frame["payload"];
        match frame["kind"].as_str() {
            Some("hello") if !self.connected || conn == 1 => {
                if conn == 1 {
                    self.evict(0);
                }
                self.queue(conn,Reply::Frame(json!({
                    "kind":"hello","payload":{"fromDomain":"zulu.test","ver":1,"resumeFromSeq":0}
                })));
                self.connected = true;
                self.drain();
            }
            Some("hello" | "ephemeral" | "bogus") => {} // no reply or durable message
            Some("msg") if payload["peerSeq"].is_i64() => {
                let seq = payload["peerSeq"].as_i64().unwrap();
                let stanza = frame["stanzaId"].as_str().unwrap();
                let bytes = body
                    .unwrap()
                    .rsplit_once("\"payload\":")
                    .map_or(0, |(_, raw)| raw.len() - 2);
                self.inbound(name, conn, seq, stanza, payload, bytes);
            }
            Some("ack" | "receipt") => {
                if let Some(seq) = payload["peerSeq"]
                    .as_i64()
                    .filter(|seq| (0..=self.sent).contains(seq))
                {
                    self.acked = self.acked.max(seq);
                    // federation_ack advances the durable high-water mark
                    // separately from the exact stanza's delivery receipt.
                    if seq > 0 {
                        self.outbox.get_mut(PEER).unwrap()[seq as usize - 1]["acked"] = true.into();
                    }
                    self.drain();
                } else {
                    self.evict(conn);
                }
            }
            Some("replay_req") => {
                let seq = payload["peerSeq"].as_i64().unwrap();
                if (1..=self.sent + 1).contains(&seq) {
                    self.sent = self.acked.max(seq - 1);
                    self.drain();
                } else {
                    self.evict(conn);
                }
            }
            _ => self.evict(conn),
        }
    }

    fn inbound(
        &mut self,
        name: &str,
        conn: usize,
        seq: i64,
        stanza: &str,
        env: &Value,
        bytes: usize,
    ) {
        let kind = env["contentType"].as_str().unwrap();
        let data = &env["payload"];
        let peer = if name.starts_with("room_") {
            "bravo.test"
        } else {
            PEER
        };
        // Only eligible unknown content contributes to the advisory rate
        // counter. The NUL and oversize inputs cannot enter that counter.
        let unknown = name.starts_with("unknown_content_type");
        if unknown
            && !matches!(
                name,
                "unknown_content_type_big" | "unknown_content_type_nul_payload"
            )
        {
            self.ingress += 1;
        }
        let next = self.cursor.unwrap_or(0) + 1;
        if seq > next {
            self.queue(
                conn,
                Reply::Frame(json!({"kind":"replay_req","payload":{"peerSeq":next}})),
            );
            return;
        }
        self.queue(
            conn,
            Reply::Frame(json!({"kind":"ack","stanzaId":stanza,"payload":{"peerSeq":seq}})),
        );
        self.cursor.get_or_insert(0);
        if seq < next {
            return;
        }
        self.cursor = Some(seq);
        let redacted = unknown
            || stanza.contains('\0')
            || kind.contains('\0')
            || data["body"]
                .as_str()
                .is_some_and(|body| body.contains('\0'));
        let stored_kind = kind.replace('\0', "\u{fffd}");
        let retained = if redacted {
            json!({"redacted":true,"contentType":stored_kind,"bytes":bytes})
        } else if kind == CHAT {
            json!({"fromAddr":data["fromAddr"],"toAddr":data["toAddr"],"clientMsgId":data["clientMsgId"]})
        } else {
            json!({"op":data["op"],"roomId":data["roomId"],"originDomain":data["originDomain"],"clientMsgId":data["clientMsgId"]})
        };
        self.inbox.push(json!({
            "peer_domain":peer,"peer_seq":seq,"stanza_id":stanza.replace('\0',"\u{fffd}"),
            "content_type":stored_kind,"payload":retained,
        }));
        // Consuming an untrusted or unrouteable stanza advances the cursor,
        // but must not create or update a chat message.
        if redacted
            || kind != CHAT
            || (seq == 1
                && (name.starts_with("chat_poison_")
                    || matches!(name, "chat_payload_null" | "chat_payload_missing")))
        {
            return;
        }
        let reason = match name {
            "chat_quarantine_mixed_charset" => Some("mixed-charset"),
            "chat_quarantine_fake_html" => Some("hidden:text:display-none"),
            _ => None,
        };
        assert_eq!(data["fromAddr"], "alice@alpha.test");
        assert_eq!(data["toAddr"], "carol@zulu.test");
        self.chat.push(json!({
            "federated_peer_domain":peer,"federated_remote_id":data["fromAddr"],"kind":"dm",
            "seq":self.chat.len()+1,"federated_sender_addr":data["fromAddr"],"federated_origin_domain":peer,
            "federated_stanza_id":data["clientMsgId"],"body":data["body"],
            "spam_quarantined":reason.is_some(),"spam_reason":reason,
        }));
    }

    pub fn verify(&self, name: &str, effects: &BTreeMap<String, Value>) {
        assert!(
            self.pending.values().all(VecDeque::is_empty),
            "{name}: unread peer reply"
        );
        assert_eq!(effects.len(), 6);
        let cursor: Vec<_> = self
            .cursor
            .map(|seq| {
                json!({"peer_domain":self.inbox.first()
            .map_or(PEER, |row|row["peer_domain"].as_str().unwrap()),"last_applied_seq":seq})
            })
            .into_iter()
            .collect();
        let peers:Vec<_> = self.outbox.iter().map(|(peer,rows)|json!({
            "peer_domain": peer, "last_seq":rows.len(), "last_acked_seq":if peer==PEER {self.acked} else {0}
        })).collect();
        let outbox: Vec<_> = self.outbox.values().flatten().collect();
        let ingress: Vec<_> = (self.ingress > 0)
            .then(|| json!({"peer_domain":PEER,"msgs":self.ingress}))
            .into_iter()
            .collect();
        assert_eq!(effects["cursor"], json!(cursor), "{name} cursor");
        assert_eq!(effects["inbox"], json!(self.inbox), "{name} inbox");
        assert_eq!(effects["chat"], json!(self.chat), "{name} chat");
        assert_eq!(effects["peers"], json!(peers), "{name} peers");
        assert_eq!(effects["outbox"], json!(outbox), "{name} outbox");
        assert_eq!(effects["ingress"], json!(ingress), "{name} ingress");
    }
}
