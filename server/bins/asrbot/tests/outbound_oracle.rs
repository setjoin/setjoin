//! LiveKit signalling v17, lossy captions and FunASR two-pass frames at the
//! compiled process boundary. Fixtures own the speaker, track and PCM input.

use crate::support;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::Duration;
use support::backend::{free_port, spawn, wait_ready, Proc};
use support::fake_funasr::{FakeFunasr, Frame};
use support::fake_sfu::{FakeSfu, SfuOptions, SignalObs, SPEAKER_IDENTITY, SPEAKER_TRACK_SID};
use support::raw_http::{self, Request};

const TOKEN: &str = "test-control-token";
const ROOM_TOKEN: &str = "test-room-token";
const QUERY: &str = "version=2.18.1&protocol=17&&auto_subscribe=1&sdk=go&os=linux";
const AGENT: &str = "Go-http-client/1.1";
const WS_HEADERS: [&str; 7] = [
    "authorization",
    "connection",
    "host",
    "sec-websocket-key",
    "sec-websocket-version",
    "upgrade",
    "user-agent",
];

struct Run {
    port: u16,
    proc: Proc,
}

impl Run {
    async fn start(livekit_url: String, funasr_url: String) -> Self {
        let port = free_port();
        let proc = spawn(&[
            ("ASR_LISTEN".into(), format!("127.0.0.1:{port}")),
            ("ASR_TOKEN".into(), TOKEN.into()),
            ("LIVEKIT_URL".into(), livekit_url),
            ("FUNASR_URL".into(), funasr_url),
        ]);
        wait_ready(port).await;
        let run = Self { port, proc };
        let start = json!({"room":"meeting-1","token":ROOM_TOKEN});
        assert_eq!(
            run.call("POST", "/start", &start.to_string()).await,
            json!({})
        );
        run
    }

    async fn call(&self, method: &str, path: &str, body: &str) -> Value {
        let auth = format!("Bearer {TOKEN}");
        let response = raw_http::send(
            self.port,
            &Request {
                method,
                path,
                headers: &[("Authorization", &auth)],
                body: body.as_bytes(),
            },
        )
        .await
        .expect("control");
        assert_eq!(response.status, 200, "{path}");
        serde_json::from_str(&response.body).expect("control response")
    }

    async fn finish(self) -> Vec<Value> {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let rooms = self.call("GET", "/status", "").await;
                if rooms == json!({"rooms":[]}) {
                    break;
                }
                assert_eq!(rooms, json!({"rooms":["meeting-1"]}));
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("room failed to release");
        self.proc.terminate();
        let (code, events) = self.proc.finish().await;
        assert_eq!(code, 0);
        assert_eq!(events.first().unwrap()["msg"], "asrbotd listening");
        assert_eq!(
            events.last().unwrap(),
            &json!({"level":"INFO","msg":"shutting down"})
        );
        for event in &events {
            let text = event.to_string();
            assert!(
                !text.contains(ROOM_TOKEN) && !text.contains(TOKEN) && !text.contains("ni hao"),
                "logs must omit credentials and transcripts"
            );
        }
        events
    }
}

fn handshake(headers: &[(String, String)], livekit: bool) {
    let mut names: Vec<_> = headers.iter().map(|(k, _)| k.as_str()).collect();
    names.sort_unstable();
    let mut expected = WS_HEADERS;
    if !livekit {
        expected[0] = "accept-encoding";
    }
    assert_eq!(names, expected);
    let value = |name| headers.iter().find(|(k, _)| k == name).unwrap().1.as_str();
    assert_eq!(value("user-agent"), AGENT);
    assert_eq!(value("sec-websocket-version"), "13");
    assert!(value("upgrade").eq_ignore_ascii_case("websocket"));
    if livekit {
        assert_eq!(value("authorization"), format!("Bearer {ROOM_TOKEN}"));
    } else {
        assert_eq!(value("accept-encoding"), "gzip");
    }
}

fn verify_livekit(sfu: &FakeSfu, reconnect: bool) {
    let seen = sfu.observed.lock().unwrap();
    let upgrade = seen.upgrade.as_ref().expect("LiveKit handshake");
    assert_eq!(upgrade.path_and_query, format!("/rtc?{QUERY}"));
    handshake(&upgrade.headers, true);
    let mut targets = BTreeSet::new();
    let mut ordered = vec![];
    for signal in &seen.signals {
        match signal {
            SignalObs::Trickle { target } => {
                targets.insert(*target);
            }
            message => ordered.push(message.clone()),
        }
    }
    assert_eq!(targets, BTreeSet::from([0, 1]));
    assert_eq!(
        ordered,
        [
            SignalObs::Answer("answer".into()),
            SignalObs::Offer("offer".into()),
            SignalObs::Leave {
                reason: 1,
                action: 0,
                can_reconnect: false
            }
        ]
    );
    let mut channels: Vec<_> = seen
        .channels
        .iter()
        .map(|ch| (ch.label.as_str(), ch.ordered))
        .collect();
    channels.sort_unstable();
    assert_eq!(channels, [("_lossy", false), ("_reliable", true)]);
    let mut captions = vec![];
    for packet in &seen.data {
        assert_eq!(
            (
                packet.channel.as_str(),
                packet.kind,
                packet.sequence,
                packet.topic.as_ref(),
                packet.destinations
            ),
            ("_lossy", 0, 0, None, 0)
        );
        let frame: Value = serde_json::from_slice(&packet.payload).unwrap();
        if frame != json!({"t":"cc","hb":true}) {
            captions.push(frame);
        }
    }
    let caption = |text: &str, last: bool| json!({"t":"cc","sid":SPEAKER_TRACK_SID,"p":SPEAKER_IDENTITY,"text":text,"final":last});
    let mut expected = vec![caption("ni hao", false)];
    if reconnect {
        expected.push(caption("ni hao", false));
    }
    expected.push(caption("ni hao.", true));
    assert_eq!(captions, expected);
}

fn verify_funasr(funasr: &FakeFunasr, reconnect: bool) {
    let f = funasr.observed.lock().unwrap();
    let count = if reconnect { 2 } else { 1 };
    assert_eq!(f.connections, count);
    assert_eq!(f.upgrades.len(), count);
    for (target, headers) in &f.upgrades {
        assert_eq!(target, "/");
        handshake(headers, false);
    }
    let config = json!({"mode":"2pass","chunk_size":[5,10,5],"chunk_interval":10,"wav_name":SPEAKER_TRACK_SID,"wav_format":"pcm","audio_fs":16000,"is_speaking":true});
    let mut frames = f.frames.iter().peekable();
    for index in 1..=count {
        let Some((id, Frame::Text(text))) = frames.next() else {
            panic!("expected config")
        };
        assert_eq!(*id, index);
        assert_eq!(serde_json::from_str::<Value>(text).unwrap(), config);
        // 20 ms of mono, 16 kHz PCM16.
        let mut audio = 0;
        while let Some((id, Frame::Binary(size))) = frames.peek() {
            assert_eq!((*id, *size), (index, 640));
            frames.next();
            audio += 1;
        }
        assert!(audio > 0);
        if index < count {
            assert_eq!(audio, 10, "the fake closed after 10 packets");
        } else {
            let Some((id, Frame::Text(stop))) = frames.next() else {
                panic!("expected end of speech")
            };
            assert_eq!(*id, index);
            assert_eq!(
                serde_json::from_str::<Value>(stop).unwrap(),
                json!({"is_speaking":false})
            );
        }
    }
    assert!(frames.next().is_none(), "frames after final close");
}

async fn captions(options: SfuOptions, reconnect: bool) {
    let server_stop = options.leave_after_audio;
    let funasr = FakeFunasr::start_with("ni hao", "ni hao.", reconnect.then_some(10)).await;
    let sfu = FakeSfu::start(options).await;
    let run = Run::start(sfu.url(), funasr.url()).await;
    tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            if sfu
                .observed
                .lock()
                .unwrap()
                .data
                .iter()
                .any(|d| serde_json::from_slice::<Value>(&d.payload).unwrap()["final"] == true)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("missing final caption");
    if !server_stop {
        assert_eq!(
            run.call("POST", "/stop", r#"{"room":"meeting-1"}"#).await,
            json!({})
        );
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        while !sfu.observed.lock().unwrap().left {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("client must send Leave");
    let events = run.finish().await;
    assert_eq!(
        events
            .iter()
            .filter(|e| e["msg"] == "funasr session degraded, reconnecting")
            .count(),
        usize::from(reconnect)
    );
    verify_livekit(&sfu, reconnect);
    verify_funasr(&funasr, reconnect);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bot_process_delivers_partial_and_final_captions() {
    captions(SfuOptions::default(), false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_leaves_an_active_room_before_exit() {
    let funasr = FakeFunasr::start("p", "f").await;
    let sfu = FakeSfu::start(SfuOptions::default()).await;
    let run = Run::start(sfu.url(), funasr.url()).await;
    tokio::time::timeout(Duration::from_secs(30), async {
        while sfu.observed.lock().unwrap().data.is_empty() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("room must be publishing before shutdown");
    run.proc.terminate();
    let (code, _) = run.proc.finish().await;
    assert_eq!(code, 0);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !sfu.observed.lock().unwrap().left {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("SIGTERM must send a client Leave without a control stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_participant_info_defers_the_track_until_the_speaker_is_known() {
    captions(
        SfuOptions {
            late_participant_info: true,
            ..SfuOptions::default()
        },
        false,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_initiated_leave_releases_the_room_without_a_stop_request() {
    captions(
        SfuOptions {
            leave_after_audio: true,
            ..SfuOptions::default()
        },
        false,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn funasr_drop_reconnects_with_a_fresh_config_frame() {
    captions(SfuOptions::default(), true).await;
}

#[tokio::test]
async fn validation_errors_omit_echoed_room_tokens_and_oversized_bodies() {
    let oversized = std::str::from_utf8(&[b'x'; 8193]).unwrap();
    for (body, expected) in [
        (ROOM_TOKEN, "[redacted]"),
        (oversized, "invalid LiveKit validation body"),
    ] {
        let livekit =
            support::refusing_livekit::RefusingLiveKit::start("401 Unauthorized", body).await;
        let funasr = FakeFunasr::start("p", "f").await;
        let run = Run::start(livekit.url(), funasr.url()).await;
        let events = run.finish().await;
        let failure = events
            .iter()
            .find(|e| e["msg"] == "livekit connect failed")
            .expect("validation error");
        assert_eq!(failure["err"], expected);
        assert_eq!(livekit.seen.lock().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn refused_livekit_join_is_diagnosed_with_a_validate_request() {
    let livekit =
        support::refusing_livekit::RefusingLiveKit::start("401 Unauthorized", "invalid token")
            .await;
    let funasr = FakeFunasr::start("ni hao", "ni hao.").await;
    let run = Run::start(livekit.url(), funasr.url()).await;
    let events = run.finish().await;
    let requests = livekit.seen.lock().unwrap();
    assert_eq!(requests.len(), 2);
    for (r, path) in requests.iter().zip(["/rtc", "/rtc/validate"]) {
        assert_eq!(r.method, "GET");
        assert_eq!(r.target, format!("{path}?{QUERY}"));
        assert_eq!(r.authorization, [format!("Bearer {ROOM_TOKEN}")]);
        assert_eq!(r.user_agent, [AGENT]);
    }
    assert_eq!(requests[0].header_names, WS_HEADERS);
    assert_eq!(
        requests[1].header_names,
        ["accept-encoding", "authorization", "host", "user-agent"]
    );
    let failures: Vec<_> = events
        .iter()
        .filter(|e| e["msg"] == "livekit connect failed")
        .collect();
    assert_eq!(
        failures,
        [
            &json!({"level":"ERROR","msg":"livekit connect failed","room":"meeting-1","err":"unauthorized: invalid token"})
        ]
    );
    assert_eq!(funasr.observed.lock().unwrap().connections, 0);
}
