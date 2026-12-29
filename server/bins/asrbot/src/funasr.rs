//! The FunASR streaming-ASR WebSocket seam (Go `internal/funasr`).
//!
//! One initial JSON config frame (`2pass` streaming mode), then binary PCM16LE
//! frames, results as JSON on the same connection. A dropped connection emits a
//! degraded result and reconnects after a fixed backoff; it never returns an
//! error to the caller. Closing sends `{"is_speaking":false}` and keeps reading
//! (bounded by `FINAL_DRAIN_GRACE`) for the 2pass final the server flushes
//! about 400 ms later, then closes itself.

use crate::log::{self, s};
use crate::wsdial::{self, Socket};
use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

pub const RECONNECT_BACKOFF: Duration = Duration::from_millis(500);
pub const FINAL_DRAIN_GRACE: Duration = Duration::from_secs(5);
const DIAL_TIMEOUT: Duration = Duration::from_secs(2);

/// One recognition update. `degraded` is a synthetic marker (no text) emitted
/// when the connection to the runtime drops.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FunResult {
    pub text: String,
    pub is_final: bool,
    pub degraded: bool,
}

/// What a worker holds for one open stream.
pub struct StreamHandle {
    pub sender: StreamSender,
    pub results: mpsc::Receiver<FunResult>,
    pub closer: StreamCloser,
}

#[derive(Clone)]
pub struct StreamSender {
    tx: mpsc::Sender<Vec<u8>>,
    closed: CancellationToken,
    cancel: CancellationToken,
}

impl StreamSender {
    /// Queue PCM; gives up when the stream is closed or its context ends.
    pub async fn send(&self, pcm: Vec<u8>) {
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => {}
            _ = self.cancel.cancelled() => {}
            _ = self.tx.send(pcm) => {}
        }
    }
}

#[derive(Clone)]
pub struct StreamCloser(CancellationToken);

impl StreamCloser {
    /// Idempotent.
    pub fn close(&self) {
        self.0.cancel();
    }
}

#[async_trait]
pub trait Recognizer: Send + Sync + 'static {
    fn stream(&self, cancel: CancellationToken, sample_rate: i64, wav_name: &str) -> StreamHandle;
}

pub struct Client {
    url: String,
}

impl Client {
    pub fn new(url: &str) -> Self {
        Self {
            url: url.to_owned(),
        }
    }
}

#[async_trait]
impl Recognizer for Client {
    fn stream(&self, cancel: CancellationToken, sample_rate: i64, wav_name: &str) -> StreamHandle {
        let (send_tx, send_rx) = mpsc::channel::<Vec<u8>>(32);
        let (results_tx, results_rx) = mpsc::channel::<FunResult>(16);
        let closed = CancellationToken::new();
        let run = Run {
            url: self.url.clone(),
            sample_rate,
            wav_name: wav_name.to_owned(),
            cancel: cancel.clone(),
            closed: closed.clone(),
            results: results_tx,
        };
        let keep_open = send_tx.clone();
        tokio::spawn(async move {
            // Cover blocked handshakes and writes too. Only a normal end of
            // speech gets time to flush queued audio and receive the final.
            tokio::select! {
                biased;
                _ = run.cancel.cancelled() => {}
                _ = run.results.closed() => {}
                _ = async {
                    run.closed.cancelled().await;
                    tokio::time::sleep(FINAL_DRAIN_GRACE).await;
                } => {}
                _ = run.run(send_rx) => {}
            }
            drop(keep_open);
        });
        StreamHandle {
            sender: StreamSender {
                tx: send_tx,
                closed: closed.clone(),
                cancel,
            },
            results: results_rx,
            closer: StreamCloser(closed),
        }
    }
}

struct Run {
    url: String,
    sample_rate: i64,
    wav_name: String,
    cancel: CancellationToken,
    closed: CancellationToken,
    results: mpsc::Sender<FunResult>,
}

pub(crate) async fn dial(url: &str) -> Result<Socket, wsdial::DialError> {
    wsdial::dial(
        url,
        &wsdial::GO_HTTP_HEADERS_WITH_GZIP,
        Some(wsdial::READ_LIMIT),
    )
    .await
}

impl Run {
    async fn run(&self, mut send_rx: mpsc::Receiver<Vec<u8>>) {
        loop {
            let attempt = tokio::time::timeout(DIAL_TIMEOUT, dial(&self.url))
                .await
                .unwrap_or_else(|_| Err(wsdial::DialError("handshake timed out".into())));
            match attempt {
                Err(err) => {
                    log::warn(
                        "funasr dial failed",
                        &[("wav_name", s(&self.wav_name)), ("err", s(err.to_string()))],
                    );
                    if !self.emit_degraded().await || !self.sleep_or_done(RECONNECT_BACKOFF).await {
                        return;
                    }
                }
                Ok(socket) => {
                    if !self.run_session(socket, &mut send_rx).await {
                        return;
                    }
                    if !self.emit_degraded().await || !self.sleep_or_done(RECONNECT_BACKOFF).await {
                        return;
                    }
                }
            }
        }
    }

    /// Drive one live connection; true means reconnect (a genuine drop).
    async fn run_session(&self, socket: Socket, send_rx: &mut mpsc::Receiver<Vec<u8>>) -> bool {
        let (mut sink, mut stream) = socket.split();
        let config = format!(
            "{{\"mode\":\"2pass\",\"chunk_size\":[5,10,5],\"chunk_interval\":10,\"wav_name\":{},\"wav_format\":\"pcm\",\"audio_fs\":{},\"is_speaking\":true}}",
            setjoin_http_wire::json_string(&self.wav_name),
            self.sample_rate
        );
        if let Err(err) = sink.send(Message::text(config)).await {
            log::warn(
                "funasr config send failed",
                &[("wav_name", s(&self.wav_name)), ("err", s(err.to_string()))],
            );
            return true;
        }

        // The reader keeps forwarding results past a requested close: the 2pass
        // final arrives after close was requested and the consumer drains.
        let (read_end_tx, mut read_end_rx) = mpsc::channel::<String>(1);
        let (results, cancel) = (self.results.clone(), self.cancel.clone());
        // Dropping the session must also stop a reader blocked on the socket.
        let mut reader = tokio::task::JoinSet::new();
        reader.spawn(async move {
            loop {
                let message = match stream.next().await {
                    Some(Ok(message)) => message,
                    Some(Err(err)) => {
                        let _ = read_end_tx.send(err.to_string()).await;
                        return;
                    }
                    None => {
                        let _ = read_end_tx.send(String::new()).await;
                        return;
                    }
                };
                let Message::Text(text) = message else {
                    if matches!(message, Message::Close(_)) {
                        let _ = read_end_tx.send(String::new()).await;
                        return;
                    }
                    continue;
                };
                let Some(result) = decode_result(text.as_bytes()) else {
                    log::warn("funasr result decode failed", &[]);
                    continue;
                };
                tokio::select! {
                    _ = results.send(result) => {}
                    _ = cancel.cancelled() => return,
                }
            }
        });

        let mut closing = false;
        let reconnect = loop {
            tokio::select! {
                _ = self.closed.cancelled(), if !closing => {
                    // Reject new audio, then consume every accepted frame before the marker.
                    closing = true;
                    send_rx.close();
                }
                pcm = send_rx.recv() => {
                    let Some(pcm) = pcm else {
                        let _ = sink.send(Message::text(r#"{"is_speaking":false}"#)).await;
                        let _ = read_end_rx.recv().await;
                        break false;
                    };
                    if let Err(err) = sink.send(Message::binary(pcm)).await {
                        log::warn("funasr frame send failed", &[("wav_name", s(&self.wav_name)), ("err", s(err.to_string()))]);
                        break true;
                    }
                }
                end = read_end_rx.recv() => {
                    if let Some(err) = end.filter(|e| !e.is_empty()) {
                        log::warn("funasr connection dropped", &[("wav_name", s(&self.wav_name)), ("err", s(err))]);
                    }
                    break true; // a clean remote close is treated as a drop too
                }
                _ = self.cancel.cancelled() => break false,
            }
        };
        let _ = sink
            .send(Message::Close(Some(CloseFrame {
                code: CloseCode::Normal,
                reason: "".into(),
            })))
            .await;
        reader.shutdown().await;
        reconnect
    }

    async fn emit_degraded(&self) -> bool {
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => false,
            _ = self.cancel.cancelled() => false,
            sent = self.results.send(FunResult { degraded: true, ..FunResult::default() }) => sent.is_ok(),
        }
    }

    async fn sleep_or_done(&self, d: Duration) -> bool {
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => false,
            _ = self.cancel.cancelled() => false,
            _ = tokio::time::sleep(d) => true,
        }
    }
}

/// FunASR's streaming-result frame as `json.Unmarshal` into `{text, is_final}`
/// reads it: case-insensitive keys, `null` ignored, wrong types drop the frame.
fn decode_result(data: &[u8]) -> Option<FunResult> {
    use serde::de::{MapAccess, Visitor};

    // A Value map loses earlier duplicates (including type errors) and can
    // reorder case variants. Apply every field in wire order.
    struct Update;
    impl<'de> Visitor<'de> for Update {
        type Value = FunResult;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a FunASR result object or null")
        }

        fn visit_unit<E>(self) -> Result<FunResult, E> {
            Ok(FunResult::default())
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<FunResult, A::Error> {
            let mut result = FunResult::default();
            while let Some((key, value)) = map.next_entry::<String, serde_json::Value>()? {
                match (key.to_lowercase().as_str(), value) {
                    ("text", serde_json::Value::String(text)) => result.text = text,
                    ("is_final", serde_json::Value::Bool(flag)) => result.is_final = flag,
                    ("text" | "is_final", serde_json::Value::Null) => {}
                    ("text" | "is_final", _) => {
                        return Err(serde::de::Error::custom("invalid FunASR field type"));
                    }
                    _ => {}
                }
            }
            Ok(result)
        }
    }
    let mut decoder = serde_json::Deserializer::from_slice(data);
    let result = serde::Deserializer::deserialize_any(&mut decoder, Update).ok()?;
    decoder.end().ok()?;
    Some(result)
}

pub type SharedRecognizer = Arc<dyn Recognizer>;

impl StreamSender {
    #[doc(hidden)]
    pub fn for_test(
        tx: mpsc::Sender<Vec<u8>>,
        closed: CancellationToken,
        cancel: CancellationToken,
    ) -> Self {
        Self { tx, closed, cancel }
    }
}

impl StreamCloser {
    #[doc(hidden)]
    pub fn for_test(token: CancellationToken) -> Self {
        Self(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stalled_handshake_degrades_and_retries_after_backoff() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let client = Client::new(&format!("ws://{}", listener.local_addr().unwrap()));
        let cancel = CancellationToken::new();
        let started = tokio::time::Instant::now();
        let mut stream = client.stream(cancel.clone(), 16000, "track");
        let (_stalled, _) = tokio::time::timeout(DIAL_TIMEOUT, listener.accept())
            .await
            .unwrap()
            .unwrap();
        let marker = tokio::time::timeout(DIAL_TIMEOUT + RECONNECT_BACKOFF, stream.results.recv())
            .await
            .expect("stalled dial must degrade")
            .unwrap();
        assert!(marker.degraded);
        let (_retry, _) = tokio::time::timeout(DIAL_TIMEOUT, listener.accept())
            .await
            .expect("stalled dial must retry")
            .unwrap();
        assert!(started.elapsed() >= DIAL_TIMEOUT + RECONNECT_BACKOFF);
        cancel.cancel();
        assert!(stream.results.recv().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn close_wins_over_ready_retry_and_unblocked_degraded_marker() {
        let (results, mut rx) = mpsc::channel(1);
        let run = Run {
            url: String::new(),
            sample_rate: 16000,
            wav_name: "track".into(),
            cancel: CancellationToken::new(),
            closed: CancellationToken::new(),
            results,
        };
        assert!(run.emit_degraded().await);
        let marker = run.emit_degraded();
        let retry = run.sleep_or_done(RECONNECT_BACKOFF);
        tokio::pin!(marker, retry);
        assert!(futures_util::poll!(&mut marker).is_pending());
        assert!(futures_util::poll!(&mut retry).is_pending());
        tokio::time::sleep(RECONNECT_BACKOFF).await;
        run.closed.cancel();
        assert!(rx.try_recv().unwrap().degraded);
        assert!(!marker.await);
        assert!(!retry.await);
        assert!(rx.is_empty());
    }

    #[test]
    fn repeated_result_fields_cannot_hide_invalid_types_or_erase_text_with_null() {
        for frame in [
            r#"{"text":false,"text":"ok"}"#,
            r#"{"is_final":1,"is_final":true}"#,
            r#"{"text":"ok"} {}"#,
        ] {
            assert_eq!(decode_result(frame.as_bytes()), None);
        }
        let frame = br#"{"text":"old","TEXT":"new","TEXT":null,"is_final":false,"IS_FINAL":true}"#;
        assert_eq!(
            decode_result(frame),
            Some(FunResult {
                text: "new".into(),
                is_final: true,
                degraded: false,
            })
        );
    }
}
