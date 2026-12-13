//! Shared SMTP peer for the host's dashboard and trust-cache tests.
#[path = "smtp_peer.rs"]
#[allow(dead_code)]
mod smtp_peer;
use serde_json::Value;
use smtp_peer::Peer;

pub(super) struct Client {
    peer: Peer,
    steps: std::vec::IntoIter<String>,
}

impl Client {
    pub async fn begin(address: std::net::SocketAddr, case: &Value, suffix: &str) -> Self {
        let name = case["name"].as_str().unwrap();
        let mut steps = case["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|step| {
                step["send"]
                    .as_str()
                    .unwrap()
                    .replace(&format!("<{name}@"), &format!("<{name}{suffix}@"))
            })
            .collect::<Vec<_>>()
            .into_iter();
        let mut peer = Peer::connect(address).await;
        assert_eq!(steps.next().unwrap(), "");
        peer.reply(220, "mailserver ESMTP").await;
        peer.send(steps.next().unwrap().as_bytes()).await;
        peer.ehlo(None).await;
        Self { peer, steps }
    }
    pub async fn deliver(&mut self) {
        self.peer.send(self.steps.next().unwrap().as_bytes()).await;
        self.peer.reply(250, "OK").await;
        self.peer.reply(250, "OK").await;
        self.peer
            .reply(354, "Start mail input; end with <CRLF>.<CRLF>")
            .await;
        self.peer.send(self.steps.next().unwrap().as_bytes()).await;
        self.peer.reply(250, "OK").await;
    }
    #[allow(dead_code)] // Only the dashboard samples a live batch.
    pub async fn noop(&mut self) {
        let step = self.steps.next().unwrap();
        assert_eq!(step, "NOOP\r\n");
        self.peer.send(step.as_bytes()).await;
        self.peer.reply(250, "OK").await;
    }
    pub async fn quit(mut self) {
        let step = self.steps.next().unwrap();
        assert_eq!(step, "QUIT\r\n");
        assert!(self.steps.next().is_none());
        self.peer.send(step.as_bytes()).await;
        self.peer.reply(221, "Bye").await;
        self.peer.closed().await;
    }
}
