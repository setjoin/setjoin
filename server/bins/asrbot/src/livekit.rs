//! A minimal LiveKit participant: the subscribe-and-publish-data client the
//! captions bot needs (Go uses `server-sdk-go` v2.18.1; this speaks the same
//! signalling protocol 17 in dual peer-connection mode).
//!
//! What it does, in Go's order: dial `/rtc` with the room token, read the
//! `JoinResponse`, build the publisher and subscriber peer connections from its
//! ICE servers, answer the server's subscriber offers, trickle ICE both ways,
//! surface subscribed audio tracks, and publish data packets on the publisher's
//! `_lossy` channel (negotiating the publisher lazily on the first publish when
//! the subscriber is primary). What it does not do: resume/reconnect (a lost
//! signal socket or failed peer connection ends the session), publish media,
//! E2EE, region discovery.

use crate::lk_proto as lk;
use crate::lk_proto::signal_request::Message as Req;
use crate::lk_proto::signal_response::Message as Resp;
use crate::log::{self, s};
use crate::worker::RtpReader;
use crate::wsdial::{self, Socket};
use async_trait::async_trait;
use bytes::BytesMut;
use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use rtc::data_channel::RTCDataChannelInit;
use rtc::rtp_transceiver::rtp_sender::RtpCodecKind;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, watch, Semaphore};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::peer_connection::{
    register_default_interceptors, MediaEngine, PeerConnection, PeerConnectionBuilder,
    PeerConnectionEventHandler, RTCConfigurationBuilder, RTCIceCandidateInit, RTCIceServer,
    RTCPeerConnectionIceEvent, RTCPeerConnectionState, RTCSdpType, RTCSessionDescription, Registry,
    SettingEngineBuilder,
};

/// The Go SDK identity this client reproduces on the wire.
pub const SDK_VERSION: &str = "2.18.1";
pub const PROTOCOL: u32 = 17;
/// `ConnectTimeout` of the Go SDK's default join options.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNAL_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_VALIDATE_BODY_BYTES: usize = 8 << 10;

#[derive(Debug)]
pub struct LkError(pub String);

impl std::fmt::Display for LkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LkError {}

fn err<E: std::fmt::Display>(e: E) -> LkError {
    LkError(e.to_string())
}

/// Wiring that tests override; production uses `Options::default()`.
#[derive(Clone)]
pub struct Options {
    /// Local UDP addresses for ICE (`0.0.0.0:0` binds every non-loopback interface).
    pub udp_bind: Vec<String>,
    pub include_loopback: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            udp_bind: vec!["0.0.0.0:0".into()],
            include_loopback: false,
        }
    }
}

#[async_trait]
pub trait RoomEvents: Send + Sync + 'static {
    /// A remote audio track is subscribed and delivering RTP.
    async fn on_track_subscribed(&self, identity: String, track: Box<dyn RtpReader>);
    /// The room ended (server leave, signal loss or peer-connection failure).
    fn on_disconnected(&self);
}

/// `ws[s]://` form of `url` (Go `ToWebsocketURL`).
pub fn to_websocket_url(url: &str) -> String {
    if url.starts_with("http") {
        url.replacen("http", "ws", 1)
    } else {
        url.to_owned()
    }
}

/// `http[s]://` form of `url` (Go `ToHttpURL`).
pub fn to_http_url(url: &str) -> String {
    if url.starts_with("ws") {
        url.replacen("ws", "http", 1)
    } else {
        url.to_owned()
    }
}

/// Go's `ConnectQueryParams` for a fresh join (the odd `&&` is preserved).
pub fn connect_query() -> String {
    format!("version={SDK_VERSION}&protocol={PROTOCOL}&&auto_subscribe=1&sdk=go&os=linux")
}

/// Handle to a joined room.
pub struct Room {
    inner: Arc<Inner>,
}

impl Drop for Room {
    fn drop(&mut self) {
        // An aborted runner cannot await disconnect. Wake the detached signal loop
        // so its Arc cannot keep the peers and room pipeline alive indefinitely.
        if !self.inner.closed.is_cancelled() {
            self.inner.signal.failed.cancel();
        }
    }
}

struct Inner {
    signal: SignalSink,
    local_sid: String,
    publisher: Arc<dyn PeerConnection>,
    subscriber: Arc<dyn PeerConnection>,
    subscriber_primary: bool,
    connected: [Arc<AtomicBool>; 2], // [publisher, subscriber]
    lossy: Arc<dyn DataChannel>,
    lossy_open: watch::Receiver<bool>,
    reliable_open: watch::Receiver<bool>,
    negotiated: AtomicBool,
    negotiate_lock: tokio::sync::Mutex<()>,
    server_left: AtomicBool,
    closed: CancellationToken,
    events: Arc<dyn RoomEvents>,
}

type Sink = futures_util::stream::SplitSink<Socket, Message>;

#[derive(Clone)]
struct SignalSink {
    sink: Arc<tokio::sync::Mutex<Sink>>,
    failed: CancellationToken,
}

impl SignalSink {
    fn new(sink: Sink) -> Self {
        Self {
            sink: Arc::new(tokio::sync::Mutex::new(sink)),
            failed: CancellationToken::new(),
        }
    }

    async fn leave(&self) -> Result<(), LkError> {
        self.send(Req::Leave(lk::LeaveRequest {
            reason: lk::DisconnectReason::ClientInitiated as i32,
            ..Default::default()
        }))
        .await
    }

    async fn send(&self, message: Req) -> Result<(), LkError> {
        let request = lk::SignalRequest {
            message: Some(message),
        };
        // A blocked write also prevents the signalling loop from reading revocations.
        let write = async {
            let mut sink = self.sink.lock().await;
            if self.failed.is_cancelled() {
                return Err(LkError("LiveKit signal closed".into()));
            }
            sink.send(Message::binary(request.encode_to_vec()))
                .await
                .map_err(err)
        };
        // Revoking the first speaker can drop a pending publisher offer mid-write.
        // An interrupted write has no confirmed outcome, just like a timeout.
        let unfinished = self.failed.clone().drop_guard();
        let result = tokio::time::timeout(SIGNAL_WRITE_TIMEOUT, write)
            .await
            .unwrap_or_else(|_| Err(LkError("LiveKit signal write timed out".into())));
        if result.is_ok() {
            let _ = unfinished.disarm();
        }
        result
    }

    async fn close(&self, deadline: tokio::time::Instant) {
        if !self.failed.is_cancelled() {
            let close = async { self.sink.lock().await.close().await };
            let _ = tokio::time::timeout_at(deadline, close).await;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Publisher,
    Subscriber,
}

const MAX_PC_EVENTS: usize = 1024;
const MAX_PENDING_TRACKS: usize = 256;

#[derive(Clone)]
enum PcEvent {
    Candidate(Target, RTCIceCandidateInit),
    State(Target, RTCPeerConnectionState),
    Track(Arc<PendingTrack>),
}

struct PendingTrack {
    track: Arc<dyn TrackRemote>,
    changes: Mutex<Option<broadcast::Receiver<ParticipantChange>>>,
}

struct PeerEvents {
    rx: broadcast::Receiver<PcEvent>,
    pending_tracks: Arc<Semaphore>,
}

impl PeerEvents {
    fn channel() -> (broadcast::Sender<PcEvent>, Self) {
        // Callbacks cannot block the peer driver. A lagged receiver must end
        // the room because a lost event could have been a terminal state.
        let (tx, rx) = broadcast::channel(MAX_PC_EVENTS);
        let pending_tracks = Arc::new(Semaphore::new(MAX_PENDING_TRACKS));
        (tx, Self { rx, pending_tracks })
    }

    async fn recv(&mut self) -> Option<PcEvent> {
        match self.rx.recv().await {
            Ok(event) => Some(event),
            Err(broadcast::error::RecvError::Closed) => None,
            Err(broadcast::error::RecvError::Lagged(_)) => {
                log::warn("livekit peer event queue overflow", &[]);
                None
            }
        }
    }

    fn reserve_track(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.pending_tracks.clone().try_acquire_owned().ok()
    }
}

struct Handler {
    target: Target,
    tx: broadcast::Sender<PcEvent>,
    changes: broadcast::Sender<ParticipantChange>,
}

#[async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        if let Ok(init) = event.candidate.to_json() {
            let _ = self.tx.send(PcEvent::Candidate(self.target, init));
        }
    }
    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        let _ = self.tx.send(PcEvent::State(self.target, state));
    }
    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        // A disconnect can arrive while the track is still in the peer event queue.
        let _ = self.tx.send(PcEvent::Track(Arc::new(PendingTrack {
            track,
            changes: Mutex::new(Some(self.changes.subscribe())),
        })));
    }
}

async fn build_pc(
    ice: &[lk::IceServer],
    target: Target,
    tx: broadcast::Sender<PcEvent>,
    participants: &Participants,
    options: &Options,
) -> Result<Arc<dyn PeerConnection>, LkError> {
    let mut media = MediaEngine::default();
    media.register_default_codecs().map_err(err)?;
    let registry = register_default_interceptors(Registry::new(), &mut media).map_err(err)?;
    let servers: Vec<RTCIceServer> = ice
        .iter()
        .map(|s| RTCIceServer {
            urls: s.urls.clone(),
            username: s.username.clone(),
            credential: s.credential.clone(),
        })
        .collect();
    let config = RTCConfigurationBuilder::new()
        .with_ice_servers(servers)
        .build();
    let setting = SettingEngineBuilder::new()
        .with_include_loopback_candidate(options.include_loopback)
        .build();
    let pc = PeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(media)
        .with_setting_engine(setting)
        .with_interceptor_registry(registry)
        .with_handler(Arc::new(Handler {
            target,
            tx,
            changes: participants.changed.clone(),
        }))
        .with_udp_addrs(options.udp_bind.clone())
        .build()
        .await
        .map_err(err)?;
    Ok(Arc::new(pc))
}

fn nested_message<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], LkError> {
    let len = prost::decode_length_delimiter(&mut *bytes).map_err(err)?;
    let (message, rest) = bytes
        .split_at_checked(len)
        .ok_or_else(|| LkError("truncated LiveKit message".into()))?;
    *bytes = rest;
    Ok(message)
}

// Prost keeps the last scalar and narrows enum varints to i32. Check the
// routing fields on the wire before trusting the decoded room, speaker or peer.
fn check_binary_fields(
    mut fields: &[u8],
    last_scalar: u32,
    enum_tag: Option<u32>,
) -> Result<(), LkError> {
    use prost::encoding::{decode_key, decode_varint, skip_field};

    let mut seen = 0_u8;
    while !fields.is_empty() {
        let (tag, wire) = decode_key(&mut fields).map_err(err)?;
        if tag <= last_scalar {
            if seen & (1 << tag) != 0 {
                return Err(LkError("duplicate LiveKit routing field".into()));
            }
            seen |= 1 << tag;
        }
        if Some(tag) == enum_tag {
            i32::try_from(decode_varint(&mut fields).map_err(err)?).map_err(err)?;
        } else {
            skip_field(wire, tag, &mut fields, Default::default()).map_err(err)?;
        }
    }
    Ok(())
}

fn check_binary_participants(mut bytes: &[u8], join: bool) -> Result<(), LkError> {
    use prost::encoding::{decode_key, skip_field};

    let mut body = nested_message(&mut bytes)?;
    let mut room_seen = false;
    let mut local_seen = false;
    while !body.is_empty() {
        let (tag, wire) = decode_key(&mut body).map_err(err)?;
        match (join, tag) {
            (true, 1) if room_seen => return Err(LkError("duplicate LiveKit room".into())),
            (true, 1) => {
                room_seen = true;
                check_binary_fields(nested_message(&mut body)?, 2, None)?;
                continue;
            }
            (true, 2) if local_seen => return Err(LkError("duplicate local participant".into())),
            (true, 2) => local_seen = true,
            (true, 3) | (false, 1) => {}
            _ => {
                skip_field(wire, tag, &mut body, Default::default()).map_err(err)?;
                continue;
            }
        }
        check_binary_fields(nested_message(&mut body)?, 3, Some(3))?;
    }
    Ok(())
}

fn decode_binary_signal(mut bytes: &[u8]) -> Result<lk::SignalResponse, LkError> {
    // Prost merges oneof fields, so a later update could erase an earlier Leave.
    let mut message = None;
    while !bytes.is_empty() {
        let (tag, wire) = prost::encoding::decode_key(&mut bytes).map_err(err)?;
        let mut raw = bytes;
        let mut field = lk::SignalResponse::default();
        field
            .merge_field(tag, wire, &mut bytes, Default::default())
            .map_err(err)?;
        let Some(next) = field.message else { continue };
        match &next {
            Resp::Join(_) => check_binary_participants(raw, true)?,
            Resp::Update(_) => check_binary_participants(raw, false)?,
            Resp::Trickle(_) => check_binary_fields(nested_message(&mut raw)?, 2, Some(2))?,
            _ => {}
        }
        if message.replace(next).is_some() {
            return Err(LkError("multiple LiveKit signal messages".into()));
        }
    }
    Ok(lk::SignalResponse { message })
}

fn decode_signal(message: Message) -> Option<Result<lk::SignalResponse, LkError>> {
    let decoded = match message {
        Message::Binary(bytes) => decode_binary_signal(bytes.as_ref()),
        Message::Text(text) => serde_json::from_str(text.as_str()).map_err(err),
        _ => return None,
    };
    Some(decoded.and_then(|response| {
        let participants = match &response.message {
            Some(Resp::Join(join)) => &join.other_participants,
            Some(Resp::Update(update)) => &update.participants,
            _ => return Ok(response),
        };
        for p in participants {
            if p.sid.is_empty() || lk::participant_info::State::try_from(p.state).is_err() {
                return Err(LkError("invalid LiveKit participant update".into()));
            }
        }
        Ok(response)
    }))
}

impl Room {
    /// Join `room_url` with `token`. Everything (dial, join response, peer
    /// connection up) must finish within `CONNECT_TIMEOUT`.
    pub async fn connect(
        room_url: &str,
        room_name: &str,
        token: &str,
        events: Arc<dyn RoomEvents>,
        options: Options,
    ) -> Result<Room, LkError> {
        // A half-built room (sockets, peer connections, the read loop) is torn down on every
        // failure path, including the timeout that drops the join future.
        let mut started = None;
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        let outcome = tokio::time::timeout_at(
            deadline,
            Self::join(room_url, room_name, token, events, options, &mut started),
        )
        .await;
        let failure = match outcome {
            Ok(Ok(Some(room))) => return Ok(room),
            Ok(Ok(None)) => return Err(LkError("server left before join".into())),
            Ok(Err(first)) => first,
            Err(_) => LkError("could not connect: timed out".into()),
        };
        if let Some(room) = started {
            let inner = &room.inner;
            // A Leave during negotiation has no connected Room owner to answer it.
            if inner.server_left.load(Ordering::SeqCst) {
                let _ = tokio::time::timeout_at(deadline, inner.signal.leave()).await;
                inner.shutdown(deadline).await;
                return Err(failure);
            }
            inner.shutdown(deadline).await;
        }
        // A diagnostic must not hold a stopping room's slot for another join timeout.
        if tokio::time::Instant::now() >= deadline {
            return Err(failure);
        }
        match tokio::time::timeout_at(deadline, validate(room_url, token)).await {
            Ok(Err(reason)) => Err(reason),
            _ => Err(failure),
        }
    }

    async fn join(
        room_url: &str,
        room_name: &str,
        token: &str,
        events: Arc<dyn RoomEvents>,
        options: Options,
        started: &mut Option<Room>,
    ) -> Result<Option<Room>, LkError> {
        if room_url.is_empty() {
            return Err(LkError("url not provided".into()));
        }
        let url = format!("{}/rtc?{}", to_websocket_url(room_url), connect_query());
        let bearer = format!("Bearer {token}");
        let socket = wsdial::dial(
            &url,
            &[
                ("user-agent", wsdial::GO_USER_AGENT),
                ("authorization", bearer.as_str()),
            ],
            None,
        )
        .await
        .map_err(err)?;
        let (sink, mut stream) = socket.split();
        let signal = SignalSink::new(sink);

        // The server sends the join response as soon as the socket is up.
        let join = loop {
            let message = stream
                .next()
                .await
                .ok_or_else(|| LkError("signal closed before join".into()))?
                .map_err(err)?;
            if let Some(decoded) = decode_signal(message) {
                break decoded?;
            }
        };
        let join = match join.message {
            Some(Resp::Join(join)) => join,
            Some(Resp::Leave(_)) => {
                // There is no room owner yet to acknowledge the server's Leave.
                let _ = signal.leave().await;
                return Ok(None);
            }
            _ => return Err(LkError("unexpected first signal message".into())),
        };
        if room_name.is_empty() || join.room.as_ref().is_none_or(|room| room.name != room_name) {
            return Err(LkError("LiveKit room does not match admission".into()));
        }
        let Some(local) = join.participant else {
            return Err(LkError("missing LiveKit local participant".into()));
        };
        if local.sid.is_empty()
            || lk::participant_info::State::try_from(local.state).is_err()
            || local.state == lk::participant_info::State::Disconnected as i32
            || join.other_participants.iter().any(|p| p.sid == local.sid)
        {
            return Err(LkError("invalid LiveKit local participant".into()));
        }

        let participants = Arc::new(Participants::default());
        let (pc_tx, pc_rx) = PeerEvents::channel();
        let publisher = build_pc(
            &join.ice_servers,
            Target::Publisher,
            pc_tx.clone(),
            &participants,
            &options,
        )
        .await?;
        let subscriber = build_pc(
            &join.ice_servers,
            Target::Subscriber,
            pc_tx,
            &participants,
            &options,
        )
        .await?;

        // The lossy channel is created first, then the reliable one, as in Go.
        let lossy = publisher
            .create_data_channel(
                "_lossy",
                Some(RTCDataChannelInit {
                    ordered: false,
                    max_retransmits: Some(1),
                    ..Default::default()
                }),
            )
            .await
            .map_err(err)?;
        let reliable = publisher
            .create_data_channel("_reliable", None)
            .await
            .map_err(err)?;
        let (lossy_open, reliable_open) = (watch_open(lossy.clone()), watch_open(reliable.clone()));

        let closed = CancellationToken::new();
        let inner = Arc::new(Inner {
            signal,
            local_sid: local.sid,
            publisher,
            subscriber,
            subscriber_primary: join.subscriber_primary,
            connected: [
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
            ],
            lossy,
            lossy_open,
            reliable_open,
            negotiated: AtomicBool::new(false),
            negotiate_lock: tokio::sync::Mutex::new(()),
            server_left: AtomicBool::new(false),
            closed: closed.clone(),
            events,
        });

        for p in &join.other_participants {
            participants.update(p);
        }
        *started = Some(Room {
            inner: inner.clone(),
        });
        tokio::spawn(run_loop(inner.clone(), stream, pc_rx, participants));

        if !join.subscriber_primary || join.fast_publish {
            inner.negotiate().await?;
        }
        inner
            .wait_connected(if join.subscriber_primary { 1 } else { 0 })
            .await?;
        Ok(started.take())
    }

    /// Publish one data packet the way `LocalParticipant.PublishDataPacket(UserData(p))` does:
    /// a `User` packet on the lossy channel, no topic, no destinations.
    pub async fn publish_data(&self, payload: &[u8]) -> Result<(), String> {
        let packet = lk::DataPacket {
            value: Some(lk::data_packet::Value::User(lk::UserPacket {
                payload: payload.to_vec(),
                ..Default::default()
            })),
            ..Default::default()
        };
        self.inner
            .ensure_publisher_connected()
            .await
            .map_err(|e| e.0)?;
        self.inner
            .lossy
            .send(BytesMut::from(packet.encode_to_vec().as_slice()))
            .await
            .map_err(|e| e.to_string())
    }

    /// Leave the room (client initiated) and tear everything down.
    pub async fn disconnect(&self) {
        let deadline = tokio::time::Instant::now() + SIGNAL_WRITE_TIMEOUT;
        if !self.inner.closed.is_cancelled() {
            let _ = self.inner.signal.leave().await;
        }
        self.inner.shutdown(deadline).await;
    }
}

fn watch_open(dc: Arc<dyn DataChannel>) -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        while let Some(event) = dc.poll().await {
            match event {
                DataChannelEvent::OnOpen => {
                    let _ = tx.send(true);
                }
                DataChannelEvent::OnClose => {
                    let _ = tx.send(false);
                }
                _ => {}
            }
        }
        let _ = tx.send(false);
    });
    rx
}

impl Inner {
    /// Negotiate the publisher once (nothing is ever added to it afterwards); concurrent
    /// first publishes serialise on the lock and the later ones find it done.
    async fn negotiate(&self) -> Result<(), LkError> {
        let _guard = self.negotiate_lock.lock().await;
        if self.negotiated.load(Ordering::SeqCst) {
            return Ok(());
        }
        let offer = self.publisher.create_offer(None).await.map_err(err)?;
        self.publisher
            .set_local_description(offer.clone())
            .await
            .map_err(err)?;
        let local = self.publisher.local_description().await.unwrap_or(offer);
        self.signal
            .send(Req::Offer(session_description(&local)))
            .await?;
        self.negotiated.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn wait_connected(&self, which: usize) -> Result<(), LkError> {
        let flag = self.connected[which].clone();
        for _ in 0..500 {
            if self.closed.is_cancelled() || self.server_left.load(Ordering::SeqCst) {
                break;
            }
            if flag.load(Ordering::SeqCst) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Err(LkError("could not establish peer connection".into()))
    }

    /// Go's `ensurePublisherConnected(true)`.
    async fn ensure_publisher_connected(&self) -> Result<(), LkError> {
        if !self.subscriber_primary {
            return self.wait_connected(0).await;
        }
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        let mut negotiated = false;
        while tokio::time::Instant::now() < deadline
            && !self.closed.is_cancelled()
            && !self.server_left.load(Ordering::SeqCst)
        {
            if self.connected[0].load(Ordering::SeqCst)
                && *self.lossy_open.borrow()
                && *self.reliable_open.borrow()
            {
                return Ok(());
            }
            if !negotiated && !self.negotiated.load(Ordering::SeqCst) {
                negotiated = true;
                self.negotiate().await?;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Err(LkError("could not ensure publisher connected".into()))
    }

    async fn shutdown(&self, deadline: tokio::time::Instant) {
        if self.closed.is_cancelled() {
            return;
        }
        self.closed.cancel();
        self.signal.close(deadline).await;
        let _ = self.publisher.close().await;
        let _ = self.subscriber.close().await;
    }
}

fn session_description(desc: &RTCSessionDescription) -> lk::SessionDescription {
    let kind = match desc.sdp_type {
        RTCSdpType::Offer => "offer",
        RTCSdpType::Answer => "answer",
        RTCSdpType::Pranswer => "pranswer",
        RTCSdpType::Rollback => "rollback",
        _ => "",
    };
    lk::SessionDescription {
        r#type: kind.into(),
        sdp: desc.sdp.clone(),
        id: 0,
        mid_to_track_id: HashMap::new(),
    }
}

fn trickle(target: Target, init: &RTCIceCandidateInit) -> Req {
    Req::Trickle(lk::TrickleRequest {
        candidate_init: serde_json::to_string(init).unwrap_or_default(),
        target: match target {
            Target::Publisher => lk::SignalTarget::Publisher as i32,
            Target::Subscriber => lk::SignalTarget::Subscriber as i32,
        },
        r#final: false,
    })
}

struct Participant {
    identity: String,
    stop: OnceLock<CancellationToken>,
}

#[derive(Clone)]
enum ParticipantChange {
    Available,
    Revoked(Arc<str>),
}

struct Participants {
    by_sid: Mutex<HashMap<String, Arc<Participant>>>,
    changed: broadcast::Sender<ParticipantChange>,
}

impl Default for Participants {
    fn default() -> Self {
        Self {
            by_sid: Mutex::default(),
            changed: broadcast::channel(MAX_PC_EVENTS).0,
        }
    }
}

impl Participants {
    fn update(&self, info: &lk::ParticipantInfo) {
        let mut map = self.by_sid.lock().unwrap_or_else(|e| e.into_inner());
        let disconnected = info.state == lk::participant_info::State::Disconnected as i32;
        let previous = if disconnected {
            map.remove(&info.sid)
        } else if map
            .get(&info.sid)
            .is_some_and(|p| p.identity == info.identity)
        {
            return;
        } else {
            map.insert(
                info.sid.clone(),
                Arc::new(Participant {
                    identity: info.identity.clone(),
                    stop: OnceLock::new(),
                }),
            )
        };
        if let Some(previous) = &previous {
            // Disconnect can win after lookup but before the first worker starts.
            previous.stop.get_or_init(CancellationToken::new).cancel();
        }
        let change = if disconnected || previous.is_some() {
            ParticipantChange::Revoked(Arc::from(info.sid.as_str()))
        } else {
            ParticipantChange::Available
        };
        let _ = self.changed.send(change);
    }

    fn participant(&self, sid: &str) -> Option<Arc<Participant>> {
        self.by_sid
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(sid)
            .cloned()
    }

    async fn resolve_track(
        &self,
        sid: &str,
        mut changes: broadcast::Receiver<ParticipantChange>,
    ) -> Option<Arc<Participant>> {
        loop {
            // Check changes through this snapshot before trusting a possibly reused SID.
            let current = self.participant(sid);
            if current.is_some() && changes.is_empty() {
                return current;
            }
            let change = changes.recv().await.ok()?;
            if matches!(change, ParticipantChange::Revoked(id) if id.as_ref() == sid) {
                return None;
            }
        }
    }
}

const MAX_PENDING_CANDIDATES: usize = 256;

/// Pending remote candidates per peer connection until its remote description exists.
#[derive(Default)]
struct Pending {
    publisher: Vec<RTCIceCandidateInit>,
    subscriber: Vec<RTCIceCandidateInit>,
    publisher_ready: bool,
    subscriber_ready: bool,
}

impl Pending {
    fn route(
        &mut self,
        trickle: lk::TrickleRequest,
    ) -> Result<Option<(lk::SignalTarget, RTCIceCandidateInit)>, LkError> {
        let Ok(target) = lk::SignalTarget::try_from(trickle.target) else {
            return Ok(None);
        };
        let Ok(init) = serde_json::from_str(&trickle.candidate_init) else {
            return Ok(None);
        };
        let (ready, queue) = match target {
            lk::SignalTarget::Publisher => (self.publisher_ready, &mut self.publisher),
            lk::SignalTarget::Subscriber => (self.subscriber_ready, &mut self.subscriber),
        };
        if ready {
            return Ok(Some((target, init)));
        }
        if queue.len() >= MAX_PENDING_CANDIDATES {
            return Err(LkError("too many pending ICE candidates".into()));
        }
        queue.push(init);
        Ok(None)
    }
}

async fn run_loop(
    inner: Arc<Inner>,
    mut stream: futures_util::stream::SplitStream<Socket>,
    mut pc_rx: PeerEvents,
    participants: Arc<Participants>,
) {
    let mut pending = Pending::default();
    loop {
        tokio::select! {
            _ = inner.closed.cancelled() => break,
            _ = inner.signal.failed.cancelled() => break,
            message = stream.next() => {
                let Some(Ok(message)) = message else { break };
                if matches!(message, Message::Close(_)) {
                    break;
                }
                let terminal = match decode_signal(message) {
                    None => continue,
                    // A corrupt signal may have contained a participant revocation.
                    Some(Err(_)) => true,
                    Some(Ok(response)) => {
                        handle_signal(&inner, &participants, &mut pending, response).await
                    }
                };
                if terminal && !inner.server_left.swap(true, Ordering::SeqCst) {
                    // Keep the signal socket open for the owner's client Leave.
                    inner.events.on_disconnected();
                    let _ = inner.publisher.close().await;
                    let _ = inner.subscriber.close().await;
                }
            }
            event = pc_rx.recv() => {
                let Some(event) = event else { break };
                match event {
                    PcEvent::Candidate(target, init) => {
                        let _ = inner.signal.send(trickle(target, &init)).await;
                    }
                    PcEvent::State(target, state) => {
                        let index = usize::from(target == Target::Subscriber);
                        match state {
                            RTCPeerConnectionState::Connected => inner.connected[index].store(true, Ordering::SeqCst),
                            RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed => {
                                inner.connected[index].store(false, Ordering::SeqCst);
                                if state == RTCPeerConnectionState::Failed {
                                    break;
                                }
                            }
                            _ => inner.connected[index].store(false, Ordering::SeqCst),
                        }
                    }
                    PcEvent::Track(track) => {
                        let Some(permit) = pc_rx.reserve_track() else {
                            log::warn("too many pending livekit tracks", &[]);
                            break;
                        };
                        spawn_track(&inner, &participants, track, permit);
                    }
                }
            }
        }
    }
    let was_open = !inner.closed.is_cancelled();
    inner
        .shutdown(tokio::time::Instant::now() + SIGNAL_WRITE_TIMEOUT)
        .await;
    if was_open && !inner.server_left.load(Ordering::SeqCst) {
        inner.events.on_disconnected();
    }
}

/// Returns true when the room is over.
async fn handle_signal(
    inner: &Arc<Inner>,
    participants: &Arc<Participants>,
    pending: &mut Pending,
    response: lk::SignalResponse,
) -> bool {
    match response.message {
        Some(Resp::Offer(offer)) => {
            let Ok(desc) = RTCSessionDescription::offer(offer.sdp) else {
                return false;
            };
            if inner.subscriber.set_remote_description(desc).await.is_err() {
                log::warn("subscriber set_remote_description failed", &[]);
                return false;
            }
            pending.subscriber_ready = true;
            for init in pending.subscriber.drain(..) {
                let _ = inner.subscriber.add_ice_candidate(init).await;
            }
            match inner.subscriber.create_answer(None).await {
                Ok(answer) => {
                    if inner
                        .subscriber
                        .set_local_description(answer.clone())
                        .await
                        .is_ok()
                    {
                        let local = inner.subscriber.local_description().await.unwrap_or(answer);
                        let _ = inner
                            .signal
                            .send(Req::Answer(session_description(&local)))
                            .await;
                    }
                }
                Err(e) => log::warn(
                    "subscriber create_answer failed",
                    &[("err", s(e.to_string()))],
                ),
            }
        }
        Some(Resp::Answer(answer)) => {
            let Ok(desc) = RTCSessionDescription::answer(answer.sdp) else {
                return false;
            };
            if inner.publisher.set_remote_description(desc).await.is_ok() {
                pending.publisher_ready = true;
                for init in pending.publisher.drain(..) {
                    let _ = inner.publisher.add_ice_candidate(init).await;
                }
            }
        }
        Some(Resp::Trickle(t)) => match pending.route(t) {
            Ok(Some((lk::SignalTarget::Publisher, init))) => {
                let _ = inner.publisher.add_ice_candidate(init).await;
            }
            Ok(Some((lk::SignalTarget::Subscriber, init))) => {
                let _ = inner.subscriber.add_ice_candidate(init).await;
            }
            Ok(None) => {}
            Err(e) => {
                log::warn(&e.0, &[]);
                return true;
            }
        },
        Some(Resp::Update(update)) => {
            for p in &update.participants {
                if p.sid == inner.local_sid {
                    if p.state == lk::participant_info::State::Disconnected as i32 {
                        return true;
                    }
                    continue;
                }
                participants.update(p);
            }
        }
        // This connection has already joined. A new roster cannot replace
        // the admitted session while its media workers are still running.
        Some(Resp::Join(_) | Resp::Leave(_)) => return true,
        None => {}
    }
    false
}

fn spawn_track(
    inner: &Arc<Inner>,
    participants: &Arc<Participants>,
    pending: Arc<PendingTrack>,
    permit: tokio::sync::OwnedSemaphorePermit,
) {
    let (inner, participants) = (inner.clone(), participants.clone());
    let Some(changes) = pending.changes.lock().ok().and_then(|mut rx| rx.take()) else {
        return;
    };
    let track = pending.track.clone();
    tokio::spawn(async move {
        let _permit = permit;
        if track.kind().await != RtpCodecKind::Audio {
            return;
        }
        let stream_id = track.stream_id().await.to_string();
        let track_id = track.track_id().await.to_string();
        let sid = stream_id.split('|').next().unwrap_or_default().to_owned();
        // A track can arrive before its participant's info: wait for it (Go defers).
        let participant = tokio::select! {
            biased;
            _ = inner.closed.cancelled() => return,
            result = participants.resolve_track(&sid, changes) => match result {
                Some(participant) => participant,
                None => return,
            },
        };
        let (tx, rx) = mpsc::channel::<Vec<u8>>(512);
        let closed = inner.closed.clone();
        let pump = track.clone();
        tokio::spawn(async move {
            loop {
                let event = next_track_event(&closed, &tx, pump.poll()).await;
                match event {
                    Some(TrackRemoteEvent::OnRtpPacket(packet)) => {
                        // A full queue drops the packet: media never back-pressures the driver.
                        let _ = tx.try_send(packet.payload.to_vec());
                    }
                    Some(_) => {}
                    None => return,
                }
            }
        });
        let identity = participant.identity.clone();
        let reader = TrackReader {
            id: track_id,
            rx,
            participant,
        };
        inner
            .events
            .on_track_subscribed(identity, Box::new(reader))
            .await;
    });
}

async fn next_track_event(
    closed: &CancellationToken,
    tx: &mpsc::Sender<Vec<u8>>,
    next: impl std::future::Future<Output = Option<TrackRemoteEvent>>,
) -> Option<TrackRemoteEvent> {
    tokio::select! {
        biased;
        _ = closed.cancelled() => None,
        _ = tx.closed() => None,
        event = next => event,
    }
}

struct TrackReader {
    id: String,
    rx: mpsc::Receiver<Vec<u8>>,
    participant: Arc<Participant>,
}

#[async_trait]
impl RtpReader for TrackReader {
    fn id(&self) -> String {
        self.id.clone()
    }
    fn worker_token(&self, room: &CancellationToken) -> CancellationToken {
        self.participant
            .stop
            .get_or_init(|| room.child_token())
            .child_token()
    }
    async fn read_rtp(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }
}

/// Go's `RTCEngine.validate`: GET `/rtc/validate` with the token to explain a failed join.
async fn validate(room_url: &str, token: &str) -> Result<(), LkError> {
    use http_body_util::{BodyExt, Empty, Limited};
    let url = format!("{}/rtc/validate?{}", to_http_url(room_url), connect_query());
    let uri: hyper::Uri = url.parse().map_err(err)?;
    let tls = uri.scheme_str() == Some("https");
    let host = uri
        .host()
        .ok_or_else(|| LkError("missing host".into()))?
        .to_owned();
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
    let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .map_err(err)?;
    let stream: Box<dyn wsdial::Io> = if tls {
        wsdial::tls_connect(&host, tcp).await.map_err(err)?
    } else {
        Box::new(tcp)
    };
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(err)?;
    tokio::spawn(conn);
    let request = hyper::Request::builder()
        .uri(uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"))
        .header("host", uri.authority().map(|a| a.as_str()).unwrap_or(""))
        .header("user-agent", wsdial::GO_USER_AGENT)
        .header("accept-encoding", "gzip")
        .header("authorization", format!("Bearer {token}"))
        .body(Empty::<bytes::Bytes>::new())
        .map_err(err)?;
    let response = sender.send_request(request).await.map_err(err)?;
    let status = response.status();
    if status == hyper::StatusCode::OK {
        return Ok(());
    }
    let body = Limited::new(response.into_body(), MAX_VALIDATE_BODY_BYTES)
        .collect()
        .await
        .map_err(|_| LkError("invalid LiveKit validation body".into()))?
        .to_bytes();
    let mut text = match status.as_u16() {
        401 => "unauthorized: ".to_owned(),
        404 => "not found".to_owned(),
        503 => "unavailable: ".to_owned(),
        _ => String::new(),
    };
    if status.as_u16() != 404 {
        text.push_str(&String::from_utf8_lossy(&body));
    }
    Err(LkError(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_publisher_offer_fails_the_signal_before_reuse() {
        use tokio_tungstenite::tungstenite::protocol::Role;

        let (io, _peer) = tokio::io::duplex(128);
        let socket = Socket::from_raw_socket(Box::new(io), Role::Client, None).await;
        let (sink, _stream) = socket.split();
        let signal = SignalSink::new(sink);
        let answer = Req::Answer(lk::SessionDescription::default());
        assert!(signal.send(answer).await.is_ok());
        let offer = || signal.send(Req::Offer(lk::SessionDescription::default()));
        {
            let _busy = signal.sink.lock().await;
            let pending = offer();
            tokio::pin!(pending);
            assert!(futures_util::poll!(&mut pending).is_pending());
            assert!(!signal.failed.is_cancelled());
        }
        assert!(signal.failed.is_cancelled());
        assert!(offer().await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_signal_write_ends_delivery_and_bounds_leave_and_close() {
        use tokio_tungstenite::tungstenite::protocol::Role;

        let (io, _peer) = tokio::io::duplex(1);
        let socket = Socket::from_raw_socket(Box::new(io), Role::Client, None).await;
        let (sink, _stream) = socket.split();
        let signal = SignalSink::new(sink);
        // A full socket holds the writer lock while the owner tries to leave.
        let write = signal.send(Req::Answer(lk::SessionDescription::default()));
        tokio::pin!(write);
        assert!(futures_util::poll!(&mut write).is_pending());
        let leave = signal.leave();
        tokio::pin!(leave);
        assert!(futures_util::poll!(&mut leave).is_pending());
        tokio::time::sleep(SIGNAL_WRITE_TIMEOUT).await;
        assert!(matches!(
            futures_util::poll!(&mut leave),
            std::task::Poll::Ready(Err(_))
        ));
        assert!(signal.failed.is_cancelled());
        assert!(matches!(
            futures_util::poll!(&mut write),
            std::task::Poll::Ready(Err(_))
        ));

        // A half-built room has only the remaining join budget for its close frame.
        let (io, _peer) = tokio::io::duplex(1);
        let socket = Socket::from_raw_socket(Box::new(io), Role::Client, None).await;
        let (sink, _stream) = socket.split();
        let signal = SignalSink::new(sink);
        let remaining = Duration::from_millis(50);
        let close = signal.close(tokio::time::Instant::now() + remaining);
        tokio::pin!(close);
        assert!(futures_util::poll!(&mut close).is_pending());
        tokio::time::sleep(remaining).await;
        assert!(futures_util::poll!(&mut close).is_ready());
    }

    #[tokio::test]
    async fn peer_event_overflow_ends_delivery_before_later_states() {
        use RTCPeerConnectionState::{Connected, Failed};

        let (tx, mut events) = PeerEvents::channel();
        let handler = Handler {
            target: Target::Subscriber,
            tx,
            changes: Participants::default().changed,
        };
        handler.on_connection_state_change(Connected).await;
        handler.on_connection_state_change(Failed).await;
        for _ in 2..MAX_PC_EVENTS {
            handler.on_connection_state_change(Connected).await;
        }
        assert!(matches!(
            events.recv().await,
            Some(PcEvent::State(Target::Subscriber, Connected))
        ));
        // Overwrite the unread failure. No later Connected may take its place.
        for _ in 0..2 {
            handler.on_connection_state_change(Connected).await;
        }
        assert!(events.recv().await.is_none());
    }

    #[test]
    fn pending_track_limit_is_per_room_and_releases_after_lookup() {
        let (_, events) = PeerEvents::channel();
        let mut waiting: Vec<_> = (0..MAX_PENDING_TRACKS)
            .map(|_| events.reserve_track().unwrap())
            .collect();
        assert!(events.reserve_track().is_none());
        assert!(PeerEvents::channel().1.reserve_track().is_some());
        drop(waiting.pop());
        assert!(events.reserve_track().is_some());
    }

    #[test]
    fn ambiguous_or_unroutable_participant_signals_fail_closed() {
        for text in [
            r#"{"update":{"participants":[{"sid":"p","state":"DISCONNECTED"}]},"update":{}}"#,
            r#"{"update":{"participants":[{"state":"DISCONNECTED"}]}}"#,
            r#"{"update":{"participants":[{"sid":"p","state":"UNKNOWN"}]}}"#,
            r#"{"join":{"otherParticipants":[{"sid":"p","state":-1}]}}"#,
        ] {
            assert!(matches!(decode_signal(Message::text(text)), Some(Err(_))));
        }
        let update = lk::SignalResponse {
            message: Some(Resp::Update(lk::ParticipantUpdate {
                participants: vec![lk::ParticipantInfo {
                    sid: "p".into(),
                    state: 99,
                    ..Default::default()
                }],
            })),
        };
        assert!(matches!(
            decode_signal(Message::binary(prost::Message::encode_to_vec(&update))),
            Some(Err(_))
        ));
        let valid = Message::text(r#"{"extension":{},"leave":{},"extra":true}"#);
        assert!(matches!(
            decode_signal(valid).unwrap().unwrap().message,
            Some(Resp::Leave(_))
        ));
    }

    #[test]
    fn binary_signals_allow_extensions_but_reject_multiple_messages() {
        // Empty length-delimited fields for an extension, Leave and Update.
        let extension = [0x7a_u8, 0];
        let leave = [0x42, 0];
        let update = [0x2a, 0];
        let valid = Message::binary([extension, leave, extension].concat());
        assert!(matches!(
            decode_signal(valid).unwrap().unwrap().message,
            Some(Resp::Leave(_))
        ));
        for fields in [[leave, update], [update, leave], [update, update]] {
            assert!(matches!(
                decode_signal(Message::binary(fields.concat())),
                Some(Err(_))
            ));
        }
    }

    #[test]
    fn binary_join_cannot_overwrite_the_admitted_room_binding() {
        // Each join includes a local participant and ends with room name "b".
        let local = b"\x12\x03\x0a\x01p";
        let join = |room: &[u8]| {
            let mut frame = vec![0x0a, (room.len() + local.len()) as u8];
            frame.extend_from_slice(room);
            frame.extend_from_slice(local);
            decode_binary_signal(&frame)
        };
        assert!(join(b"\x0a\x06\x12\x01a\x12\x01b").is_err());
        assert!(join(b"\x0a\x03\x12\x01a\x0a\x03\x12\x01b").is_err());
        assert!(join(b"\x0a\x09\x0a\x01x\x0a\x01y\x12\x01b").is_err());
        // Room extensions can repeat.
        assert!(join(b"\x0a\x0a\x0a\x01x\x18\x01\x18\x02\x12\x01b").is_ok());
    }

    #[test]
    fn binary_trickle_rejects_duplicate_fields_and_oversized_targets() {
        let candidate = br#"{"candidate":"candidate:1"}"#;
        let trickle = |target: &[u8]| {
            let len = 2 + candidate.len() + target.len();
            let mut frame = vec![0x22, len as u8, 0x0a, candidate.len() as u8];
            frame.extend_from_slice(candidate);
            frame.extend_from_slice(target);
            decode_binary_signal(&frame)
        };
        assert!(trickle(b"\x0a\x02{}").is_err());
        assert!(trickle(b"\x10\x01\x10\x00").is_err());
        // 2^32 and 2^32 + 1 would otherwise select publisher and subscriber.
        assert!(trickle(b"\x10\x80\x80\x80\x80\x10").is_err());
        assert!(trickle(b"\x10\x81\x80\x80\x80\x10").is_err());
        assert!(trickle(b"").is_ok());
        assert!(trickle(b"\x10\x01\x18\x01").is_ok());
    }

    #[test]
    fn binary_participant_fields_are_unique_per_record() {
        // Join.participant, Join.other_participants and Update.participants.
        for (outer, inner) in [(0x0a, 0x12), (0x0a, 0x1a), (0x2a, 0x0a)] {
            let signal = |fields: &[u8]| {
                let len = fields.len() as u8;
                let mut frame = vec![outer, len + 2, inner, len];
                frame.extend_from_slice(fields);
                decode_signal(Message::binary(frame)).unwrap()
            };
            assert!(signal(b"\x0a\x01a\x0a\x01b\x18\x03").is_err());
            assert!(signal(b"\x0a\x01a\x12\x01b\x12\x01c").is_err());
            assert!(signal(b"\x0a\x01a\x18\x03\x18\x02").is_err());
            // 2^32 + ACTIVE must not narrow to ACTIVE.
            assert!(signal(b"\x0a\x01a\x18\x82\x80\x80\x80\x10").is_err());
            // Two tracks and an unknown extension are legal.
            assert!(signal(b"\x0a\x01a\x18\x02\x22\x00\x22\x00\x7a\x00").is_ok());
        }
        let locals = b"\x0a\x0a\x12\x03\x0a\x01a\x12\x03\x0a\x01b";
        assert!(decode_binary_signal(locals).is_err());
        let peers = b"\x2a\x0a\x0a\x03\x0a\x01a\x0a\x03\x0a\x01b";
        assert!(decode_binary_signal(peers).is_ok());
    }

    #[test]
    fn escaped_enum_names_preserve_livekit_revocation_signals() {
        let leave = Message::text(r#"{"leave":{"reason":"PARTICIPANT\u005fREMOVED"}}"#);
        assert!(matches!(
            decode_signal(leave).unwrap().unwrap().message,
            Some(Resp::Leave(request))
                if request.reason == lk::DisconnectReason::ParticipantRemoved as i32
        ));
        let update = Message::text(
            r#"{"update":{"participants":[{"sid":"p","state":"DIS\u0043ONNECTED"}]}}"#,
        );
        assert!(matches!(
            decode_signal(update).unwrap().unwrap().message,
            Some(Resp::Update(update))
                if update.participants[0].state == lk::participant_info::State::Disconnected as i32
        ));
    }

    #[tokio::test]
    async fn pending_tracks_cannot_follow_a_disconnected_sid_to_a_replacement() {
        let participants = Participants::default();
        let changes = || participants.changed.subscribe();
        let pending = participants.resolve_track("a", changes());
        let other = participants.resolve_track("b", changes());
        tokio::pin!(pending, other);
        assert!(futures_util::poll!(&mut pending).is_pending());
        assert!(futures_util::poll!(&mut other).is_pending());
        let delayed = changes();
        participants.update(&lk::ParticipantInfo {
            sid: "a".into(),
            state: lk::participant_info::State::Disconnected as i32,
            ..Default::default()
        });
        assert!(matches!(
            futures_util::poll!(&mut pending),
            std::task::Poll::Ready(None)
        ));
        assert!(futures_util::poll!(&mut other).is_pending());

        let replacement = lk::ParticipantInfo {
            sid: "a".into(),
            identity: "replacement".into(),
            state: lk::participant_info::State::Active as i32,
            ..Default::default()
        };
        participants.update(&replacement);
        assert!(participants.resolve_track("a", delayed).await.is_none());
        let fresh = participants.resolve_track("a", changes()).await.unwrap();
        assert_eq!(fresh.identity, "replacement");
        let queued = changes();
        participants.update(&lk::ParticipantInfo {
            identity: "new speaker".into(),
            ..replacement.clone()
        });
        assert!(participants.resolve_track("a", queued).await.is_none());
        participants.update(&lk::ParticipantInfo {
            sid: "b".into(),
            identity: "other".into(),
            ..replacement
        });
        assert!(matches!(
            futures_util::poll!(&mut other),
            std::task::Poll::Ready(Some(p)) if p.identity == "other"
        ));
    }

    #[tokio::test]
    async fn pending_track_fails_closed_when_a_revocation_is_overwritten() {
        let participants = Participants::default();
        let changes = participants.changed.subscribe();
        let mut info = lk::ParticipantInfo {
            sid: "a".into(),
            state: lk::participant_info::State::Disconnected as i32,
            ..Default::default()
        };
        participants.update(&info);
        info.sid = "b".into();
        for _ in 0..MAX_PC_EVENTS {
            participants.update(&info);
        }
        info.sid = "a".into();
        info.identity = "replacement".into();
        info.state = lk::participant_info::State::Active as i32;
        participants.update(&info);
        assert!(participants.resolve_track("a", changes).await.is_none());
    }

    #[tokio::test]
    async fn disconnect_cancels_only_the_departing_participants_tracks() {
        let room = CancellationToken::new();
        let participants = Participants::default();
        let active = |sid: &str| lk::ParticipantInfo {
            sid: sid.into(),
            identity: sid.into(),
            state: lk::participant_info::State::Active as i32,
            ..Default::default()
        };
        let reader = |sid: &str| TrackReader {
            id: "track".into(),
            rx: mpsc::channel(1).1,
            participant: participants.participant(sid).unwrap(),
        };
        participants.update(&active("a"));
        participants.update(&active("b"));
        let (tx, rx) = mpsc::channel(1);
        let track = TrackReader { rx, ..reader("a") };
        let worker = crate::worker::TrackWorker::new(
            "room",
            "a",
            Box::new(crate::opus::Decoder::new().unwrap()),
            Arc::new(crate::vad::Manager::new(1, 500.0, 25)),
            Arc::new(crate::funasr::Client::new("invalid")),
            Arc::new(|_| Box::pin(async { Ok(()) })),
        );
        let first = worker.run(room.clone(), Box::new(track));
        tokio::pin!(first);
        assert!(futures_util::poll!(&mut first).is_pending());
        let other = reader("b").worker_token(&room);
        participants.update(&active("a"));
        let second = reader("a").worker_token(&room);
        assert!(futures_util::poll!(&mut first).is_pending());
        assert!(!second.is_cancelled());

        participants.update(&lk::ParticipantInfo {
            state: lk::participant_info::State::Disconnected as i32,
            ..active("a")
        });
        assert!(futures_util::poll!(&mut first).is_ready());
        assert!(tx.is_closed() && second.is_cancelled());
        assert!(participants.participant("a").is_none());
        assert!(!room.is_cancelled() && !other.is_cancelled());

        participants.update(&active("a"));
        let stale = reader("a");
        participants.update(&lk::ParticipantInfo {
            identity: "replacement".into(),
            ..active("a")
        });
        assert!(stale.worker_token(&room).is_cancelled());
        let replacement = reader("a").worker_token(&room);
        assert!(!replacement.is_cancelled());
        room.cancel();
        assert!(replacement.is_cancelled() && other.is_cancelled());
    }

    #[test]
    fn pending_candidates_are_bounded_per_peer_and_reject_unknown_targets() {
        let mut pending = Pending::default();
        let candidate = |target| lk::TrickleRequest {
            target,
            candidate_init: r#"{"candidate":"candidate:1"}"#.into(),
            ..Default::default()
        };
        assert!(serde_json::from_str::<lk::TrickleRequest>(r#"{"target":"OTHER"}"#).is_err());
        assert!(pending.route(candidate(2)).unwrap().is_none());
        assert!(pending.publisher.is_empty() && pending.subscriber.is_empty());
        for target in [lk::SignalTarget::Publisher, lk::SignalTarget::Subscriber] {
            for _ in 0..MAX_PENDING_CANDIDATES {
                assert!(pending.route(candidate(target as i32)).unwrap().is_none());
            }
            assert!(pending.route(candidate(target as i32)).is_err());
        }
        assert_eq!(pending.publisher.len(), MAX_PENDING_CANDIDATES);
        assert_eq!(pending.subscriber.len(), MAX_PENDING_CANDIDATES);
        pending.publisher.clear();
        pending.publisher_ready = true;
        assert!(matches!(
            pending.route(candidate(0)),
            Ok(Some((lk::SignalTarget::Publisher, _)))
        ));
        assert!(pending.publisher.is_empty());
    }

    #[tokio::test]
    async fn dropping_a_track_reader_stops_an_idle_pump_even_with_a_full_queue() {
        let closed = CancellationToken::new();
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(vec![1]).unwrap();
        let next = next_track_event(&closed, &tx, std::future::pending());
        tokio::pin!(next);
        assert!(futures_util::poll!(&mut next).is_pending());
        drop(rx);
        assert!(matches!(
            futures_util::poll!(&mut next),
            std::task::Poll::Ready(None)
        ));
        assert!(!closed.is_cancelled());
    }
}
