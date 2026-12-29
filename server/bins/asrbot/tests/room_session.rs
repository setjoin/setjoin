//! The bot against fake LiveKit and FunASR peripherals (no real service is contacted).

use crate::support;

use setjoin_asrbot::funasr::{Client, Recognizer, StreamHandle};
use setjoin_asrbot::livekit::{Options, CONNECT_TIMEOUT};
use setjoin_asrbot::registry::{RoomRegistry, RoomRunner};
use setjoin_asrbot::session::Sessions;
use std::sync::Arc;
use std::time::{Duration, Instant};
use support::fake_funasr::{FakeFunasr, Frame};
use support::fake_sfu::{FakeSfu, SfuOptions, SignalObs};
use tokio_util::sync::CancellationToken;

async fn wait_for(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn loopback_options() -> Options {
    Options {
        udp_bind: vec!["127.0.0.1:0".into()],
        include_loopback: true,
    }
}

#[tokio::test]
async fn stalled_join_cannot_extend_room_shutdown_with_a_second_validation_timeout() {
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let sessions = Sessions::with_parts(
        &format!("ws://{}", listener.local_addr().unwrap()),
        1,
        Arc::new(Client::new("invalid")),
        loopback_options(),
    );
    let rooms = RoomRegistry::new(1, Arc::new(sessions));
    assert!(rooms.start("meeting-1", "room-token"));
    let (_stalled, _) = tokio::time::timeout(CONNECT_TIMEOUT, listener.accept())
        .await
        .unwrap()
        .unwrap();

    // Keep both the upgrade and any subsequent validation request unanswered.
    tokio::time::pause();
    rooms.stop("meeting-1");
    assert!(!rooms.start("meeting-2", "room-token"));
    tokio::time::timeout(
        CONNECT_TIMEOUT + Duration::from_millis(100),
        rooms.shutdown(),
    )
    .await
    .expect("a failed join must release its slot within the original deadline");
    assert!(rooms.rooms().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mismatched_room_ends_before_negotiation_or_recognition() {
    let funasr = FakeFunasr::start("p", "f").await;
    let sfu = FakeSfu::start(SfuOptions::default()).await;
    let sessions = Sessions::with_parts(
        &sfu.url(),
        1,
        Arc::new(Client::new(&funasr.url())),
        loopback_options(),
    );
    // The SFU's JoinResponse names meeting-1, but only meeting-2 was admitted.
    tokio::time::timeout(
        CONNECT_TIMEOUT * 2,
        sessions.run(
            CancellationToken::new(),
            "meeting-2".into(),
            "room-token".into(),
        ),
    )
    .await
    .expect("a mismatched join must end without a control stop");
    let seen = sfu.observed.lock().unwrap();
    assert!(seen.upgrade.is_some());
    assert!(seen.signals.is_empty());
    assert_eq!(funasr.observed.lock().unwrap().connections, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_leave_before_the_first_offer_gets_a_client_leave() {
    assert_early_leave(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_leave_before_join_gets_a_client_leave_without_validation() {
    assert_early_leave(false).await;
}

async fn assert_early_leave(send_join: bool) {
    use futures_util::{FutureExt, SinkExt, StreamExt};
    use prost::Message as _;
    use setjoin_asrbot::lk_proto as lk;
    use tokio_tungstenite::tungstenite::Message;

    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let sessions = Sessions::with_parts(
        &format!("ws://{}", listener.local_addr().unwrap()),
        1,
        Arc::new(Client::new("invalid")),
        loopback_options(),
    );
    let peer = async {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let join = serde_json::json!({"join": {
            "room": {"name": "meeting-1"},
            "participant": {"sid": "PA_bot"},
            "subscriberPrimary": true
        }});
        if send_join {
            socket.send(Message::text(join.to_string())).await.unwrap();
        }
        socket.send(Message::text(r#"{"leave":{}}"#)).await.unwrap();
        let reply = socket.next().await.unwrap().unwrap().into_data();
        assert!(matches!(
            lk::SignalRequest::decode(reply).unwrap().message,
            Some(lk::signal_request::Message::Leave(leave))
                if leave.reason == lk::DisconnectReason::ClientInitiated as i32
        ));
    };
    let run = sessions.run(
        CancellationToken::new(),
        "meeting-1".into(),
        "room-token".into(),
    );
    tokio::time::timeout(CONNECT_TIMEOUT, async { tokio::join!(peer, run) })
        .await
        .expect("server Leave must end the join without waiting for a peer connection");
    assert!(listener.accept().now_or_never().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_a_connected_runner_releases_the_pipeline_without_a_server_leave() {
    let funasr = FakeFunasr::start("p", "f").await;
    let sfu = FakeSfu::start(SfuOptions::default()).await;
    let client = Arc::new(Client::new(&funasr.url()));
    let retained = Arc::downgrade(&client);
    let sessions = Sessions::with_parts(&sfu.url(), 1, client, loopback_options());
    let run = sessions.run(
        CancellationToken::new(),
        "meeting-1".into(),
        "room-token".into(),
    );
    tokio::select! {
        _ = run => panic!("room ended before the runner was dropped"),
        _ = wait_for("published data", || !sfu.observed.lock().unwrap().data.is_empty()) => {}
    }
    drop(sessions);
    tokio::time::timeout(
        CONNECT_TIMEOUT,
        wait_for("room pipeline release", || retained.upgrade().is_none()),
    )
    .await
    .expect("the signal loop retained the dropped runner's pipeline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_leave_cancels_media_and_releases_the_room_pipeline() {
    assert_media_stopped(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_participant_disconnect_without_leave_stops_media() {
    let message = tokio_tungstenite::tungstenite::Message::text(
        r#"{"update":{"participants":[{"sid":"PA_bot","state":"DISCONNECTED"}]}}"#,
    );
    assert_media_stopped(Some(message)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn second_join_cannot_leave_a_disconnected_bot_running() {
    let join = serde_json::json!({"join": {
        "room": {"name": "meeting-1"},
        "participant": {"sid": "PA_bot", "state": "DISCONNECTED"}
    }});
    let message = tokio_tungstenite::tungstenite::Message::text(join.to_string());
    assert_media_stopped(Some(message)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binary_participant_state_cannot_overwrite_a_disconnect() {
    // Update with one participant (PA_bot), DISCONNECTED followed by ACTIVE.
    let frame = b"\x2a\x0e\x0a\x0c\x0a\x06PA_bot\x18\x03\x18\x02";
    let message = tokio_tungstenite::tungstenite::Message::binary(frame.to_vec());
    assert_media_stopped(Some(message)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_signal_cannot_overwrite_a_server_leave() {
    let message = tokio_tungstenite::tungstenite::Message::text(
        r#"{"leave":{"reason":"PARTICIPANT_REMOVED"},"update":{"participants":[]}}"#,
    );
    assert_media_stopped(Some(message)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binary_update_cannot_overwrite_a_server_leave() {
    // Leave(reason = PARTICIPANT_REMOVED) followed by an empty Update in one frame.
    let frame = vec![0x42_u8, 2, 0x10, 4, 0x2a, 0];
    let message = tokio_tungstenite::tungstenite::Message::binary(frame);
    assert_media_stopped(Some(message)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_participant_batch_cannot_hide_a_disconnect() {
    let update = serde_json::json!({"update": {"participants": [
        {"sid": support::fake_sfu::SPEAKER_PARTICIPANT_SID, "state": "DISCONNECTED"},
        {"sid": false}
    ]}});
    let message = tokio_tungstenite::tungstenite::Message::text(update.to_string());
    assert_media_stopped(Some(message)).await;
}

async fn assert_media_stopped(leave_override: Option<tokio_tungstenite::tungstenite::Message>) {
    struct Probe {
        client: Client,
        opened: tokio::sync::mpsc::Sender<CancellationToken>,
    }

    impl Recognizer for Probe {
        fn stream(&self, cancel: CancellationToken, rate: i64, name: &str) -> StreamHandle {
            let _ = self.opened.try_send(cancel.clone());
            self.client.stream(cancel, rate, name)
        }
    }

    let funasr = FakeFunasr::start("p", "f").await;
    let sfu = FakeSfu::start(SfuOptions {
        silence_frames: 0,
        leave_after_audio: true,
        leave_override,
        ..SfuOptions::default()
    })
    .await;
    let (opened, mut streams) = tokio::sync::mpsc::channel(1);
    let probe = Arc::new(Probe {
        client: Client::new(&funasr.url()),
        opened,
    });
    let retained = Arc::downgrade(&probe);
    let sessions = Sessions::with_parts(&sfu.url(), 4, probe, loopback_options());
    let parent = CancellationToken::new();
    tokio::time::timeout(
        Duration::from_secs(30),
        sessions.run(parent.clone(), "meeting-1".into(), "room-token".into()),
    )
    .await
    .expect("terminal signal ends the session");
    assert!(!parent.is_cancelled());
    assert!(streams.try_recv().expect("active stream").is_cancelled());
    drop(sessions);
    wait_for("client leave", || sfu.observed.lock().unwrap().left).await;
    wait_for("room pipeline release", || retained.upgrade().is_none()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bot_joins_the_room_transcribes_the_speaker_and_publishes_captions() {
    let funasr = FakeFunasr::start("ni hao", "ni hao.").await;
    let sfu = FakeSfu::start(SfuOptions::default()).await;
    let sessions = Sessions::with_parts(
        &sfu.url(),
        4,
        Arc::new(Client::new(&funasr.url())),
        loopback_options(),
    );
    let rooms = RoomRegistry::new(2, Arc::new(sessions));

    assert!(rooms.start("meeting-1", "room-token"));
    assert_eq!(rooms.rooms(), vec!["meeting-1".to_owned()]);

    wait_for("a final caption", || {
        sfu.observed
            .lock()
            .unwrap()
            .data
            .iter()
            .any(|d| String::from_utf8_lossy(&d.payload).contains("\"final\":true"))
    })
    .await;
    rooms.stop("meeting-1");
    wait_for("the room leave", || sfu.observed.lock().unwrap().left).await;
    wait_for("release", || rooms.rooms().is_empty()).await;

    let o = sfu.observed.lock().unwrap();
    let upgrade = o.upgrade.clone().expect("upgrade recorded");
    assert_eq!(
        upgrade.path_and_query,
        "/rtc?version=2.18.1&protocol=17&&auto_subscribe=1&sdk=go&os=linux"
    );
    assert!(upgrade
        .headers
        .iter()
        .any(|(k, v)| k == "authorization" && v == "Bearer room-token"));

    // Publisher data channels: lossy (unordered) and reliable (ordered). The accepting side of
    // webrtc-rs does not surface the DCEP retransmit limit, so only `ordered` is observable.
    let mut labels: Vec<_> = o
        .channels
        .iter()
        .map(|c| (c.label.as_str(), c.ordered))
        .collect();
    labels.sort();
    assert_eq!(labels, vec![("_lossy", false), ("_reliable", true)]);

    // Every packet is a plain user packet on the lossy channel.
    assert!(!o.data.is_empty());
    for d in &o.data {
        assert_eq!(
            (
                d.channel.as_str(),
                d.kind,
                d.sequence,
                d.topic.clone(),
                d.destinations
            ),
            ("_lossy", 0, 0, None, 0)
        );
    }
    let frames: Vec<String> = o
        .data
        .iter()
        .map(|d| String::from_utf8_lossy(&d.payload).into_owned())
        .collect();
    let cc: Vec<&String> = frames.iter().filter(|f| !f.contains("\"hb\"")).collect();
    assert_eq!(
        cc,
        vec![
            r#"{"t":"cc","sid":"TR_alice_mic","p":"alice","text":"ni hao","final":false}"#,
            r#"{"t":"cc","sid":"TR_alice_mic","p":"alice","text":"ni hao.","final":true}"#,
        ]
    );

    // Signalling order: subscriber answer + trickles, a publisher offer on first publish, then leave.
    assert!(o
        .signals
        .iter()
        .any(|s| matches!(s, SignalObs::Answer(k) if k == "answer")));
    assert!(o
        .signals
        .iter()
        .any(|s| matches!(s, SignalObs::Offer(k) if k == "offer")));
    assert!(matches!(
        o.signals.last(),
        Some(SignalObs::Leave {
            reason: 1,
            action: 0,
            can_reconnect: false
        })
    ));

    // FunASR saw the config frame, PCM, and the closing frame, on one connection.
    let f = funasr.observed.lock().unwrap();
    assert_eq!(f.connections, 1);
    let texts: Vec<&str> = f
        .frames
        .iter()
        .filter_map(|(_, fr)| {
            if let Frame::Text(t) = fr {
                Some(t.as_str())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(
        texts,
        vec![
            r#"{"mode":"2pass","chunk_size":[5,10,5],"chunk_interval":10,"wav_name":"TR_alice_mic","wav_format":"pcm","audio_fs":16000,"is_speaking":true}"#,
            r#"{"is_speaking":false}"#,
        ]
    );
    assert!(
        f.frames
            .iter()
            .any(|(_, fr)| matches!(fr, Frame::Binary(n) if *n == 640)),
        "20 ms of 16 kHz PCM16 is 640 bytes"
    );
}
