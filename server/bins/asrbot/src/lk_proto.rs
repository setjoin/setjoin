//! Minimal LiveKit signalling protocol 17 protobuf + JSON definitions.
//! Replaces `livekit-protocol` to eliminate its transitive `pbjson-types`/`chrono` dependency.
#![allow(deprecated)]

use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};
use std::collections::HashMap;
use std::fmt;

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SignalRequest {
    #[prost(oneof = "signal_request::Message", tags = "1, 2, 3, 8")]
    pub message: Option<signal_request::Message>,
}

pub mod signal_request {
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Message {
        #[prost(message, tag = "1")]
        Offer(super::SessionDescription),
        #[prost(message, tag = "2")]
        Answer(super::SessionDescription),
        #[prost(message, tag = "3")]
        Trickle(super::TrickleRequest),
        #[prost(message, tag = "8")]
        Leave(super::LeaveRequest),
    }
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SignalResponse {
    #[prost(oneof = "signal_response::Message", tags = "1, 2, 3, 4, 5, 8")]
    pub message: Option<signal_response::Message>,
}

pub mod signal_response {
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Message {
        #[prost(message, tag = "1")]
        Join(super::JoinResponse),
        #[prost(message, tag = "2")]
        Answer(super::SessionDescription),
        #[prost(message, tag = "3")]
        Offer(super::SessionDescription),
        #[prost(message, tag = "4")]
        Trickle(super::TrickleRequest),
        #[prost(message, tag = "5")]
        Update(super::ParticipantUpdate),
        #[prost(message, tag = "8")]
        Leave(super::LeaveRequest),
    }
}

impl<'de> Deserialize<'de> for SignalResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = SignalResponse;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a LiveKit SignalResponse object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut msg = None;
                while let Some(key) = map.next_key::<String>()? {
                    let next = match key.as_str() {
                        "join" => signal_response::Message::Join(map.next_value()?),
                        "answer" => signal_response::Message::Answer(map.next_value()?),
                        "offer" => signal_response::Message::Offer(map.next_value()?),
                        "trickle" => signal_response::Message::Trickle(map.next_value()?),
                        "update" => signal_response::Message::Update(map.next_value()?),
                        "leave" => signal_response::Message::Leave(map.next_value()?),
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                            continue;
                        }
                    };
                    if msg.replace(next).is_some() {
                        return Err(serde::de::Error::custom("multiple LiveKit signal messages"));
                    }
                }
                Ok(SignalResponse { message: msg })
            }
        }
        deserializer.deserialize_map(V)
    }
}

#[derive(Clone, PartialEq, ::prost::Message, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct JoinResponse {
    #[prost(message, optional, tag = "1")]
    pub room: Option<Room>,
    #[prost(message, optional, tag = "2")]
    pub participant: Option<ParticipantInfo>,
    #[prost(message, repeated, tag = "3")]
    #[serde(alias = "other_participants")]
    pub other_participants: Vec<ParticipantInfo>,
    #[prost(string, tag = "4")]
    #[serde(alias = "server_version")]
    pub server_version: String,
    #[prost(message, repeated, tag = "5")]
    #[serde(alias = "ice_servers")]
    pub ice_servers: Vec<IceServer>,
    #[prost(bool, tag = "6")]
    #[serde(alias = "subscriber_primary")]
    pub subscriber_primary: bool,
    #[prost(bool, tag = "15")]
    #[serde(alias = "fast_publish")]
    pub fast_publish: bool,
}

#[derive(Clone, PartialEq, Eq, Hash, ::prost::Message, serde::Deserialize)]
#[serde(default)]
pub struct IceServer {
    #[prost(string, repeated, tag = "1")]
    pub urls: Vec<String>,
    #[prost(string, tag = "2")]
    pub username: String,
    #[prost(string, tag = "3")]
    pub credential: String,
}

#[derive(Clone, PartialEq, ::prost::Message, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SessionDescription {
    #[prost(string, tag = "1")]
    pub r#type: String,
    #[prost(string, tag = "2")]
    pub sdp: String,
    #[prost(uint32, tag = "3")]
    pub id: u32,
    #[prost(map = "string, string", tag = "4")]
    #[serde(alias = "mid_to_track_id")]
    pub mid_to_track_id: HashMap<String, String>,
}

#[derive(Clone, PartialEq, Eq, Hash, ::prost::Message, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct TrickleRequest {
    #[prost(string, tag = "1")]
    #[serde(alias = "candidate_init")]
    pub candidate_init: String,
    #[prost(enumeration = "SignalTarget", tag = "2")]
    #[serde(deserialize_with = "de_signal_target")]
    pub target: i32,
    #[prost(bool, tag = "3")]
    pub r#final: bool,
}

#[derive(Clone, PartialEq, ::prost::Message, serde::Deserialize)]
#[serde(default)]
pub struct ParticipantInfo {
    #[prost(string, tag = "1")]
    pub sid: String,
    #[prost(string, tag = "2")]
    pub identity: String,
    #[prost(enumeration = "participant_info::State", tag = "3")]
    #[serde(deserialize_with = "de_participant_state")]
    pub state: i32,
    #[prost(message, repeated, tag = "4")]
    pub tracks: Vec<TrackInfo>,
}

pub mod participant_info {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
    #[repr(i32)]
    pub enum State {
        Joining = 0,
        Joined = 1,
        Active = 2,
        Disconnected = 3,
    }
}

#[derive(Clone, PartialEq, ::prost::Message, serde::Deserialize)]
#[serde(default)]
pub struct ParticipantUpdate {
    #[prost(message, repeated, tag = "1")]
    pub participants: Vec<ParticipantInfo>,
}

#[derive(Clone, PartialEq, ::prost::Message, serde::Deserialize)]
#[serde(default)]
pub struct TrackInfo {
    #[prost(string, tag = "1")]
    pub sid: String,
    #[prost(enumeration = "TrackType", tag = "2")]
    #[serde(deserialize_with = "de_track_type")]
    pub r#type: i32,
}

#[derive(Clone, PartialEq, ::prost::Message, serde::Deserialize)]
#[serde(default)]
pub struct RegionSettings {}

#[derive(Clone, PartialEq, ::prost::Message, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LeaveRequest {
    #[prost(bool, tag = "1")]
    #[serde(alias = "can_reconnect")]
    pub can_reconnect: bool,
    #[prost(enumeration = "DisconnectReason", tag = "2")]
    #[serde(deserialize_with = "de_disconnect_reason")]
    pub reason: i32,
    #[prost(enumeration = "leave_request::Action", tag = "3")]
    #[serde(deserialize_with = "de_leave_action")]
    pub action: i32,
    #[prost(message, optional, tag = "4")]
    pub regions: Option<RegionSettings>,
}

pub mod leave_request {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
    #[repr(i32)]
    pub enum Action {
        Disconnect = 0,
        Resume = 1,
        Reconnect = 2,
    }
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DataPacket {
    #[prost(enumeration = "data_packet::Kind", tag = "1")]
    pub kind: i32,
    #[prost(string, repeated, tag = "5")]
    pub destination_identities: Vec<String>,
    #[prost(uint32, tag = "16")]
    pub sequence: u32,
    #[prost(oneof = "data_packet::Value", tags = "2")]
    pub value: Option<data_packet::Value>,
}

pub mod data_packet {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
    #[repr(i32)]
    pub enum Kind {
        Reliable = 0,
        Lossy = 1,
    }
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Value {
        #[prost(message, tag = "2")]
        User(super::UserPacket),
    }
}

#[derive(Clone, PartialEq, Eq, Hash, ::prost::Message)]
pub struct UserPacket {
    #[prost(bytes = "vec", tag = "2")]
    pub payload: Vec<u8>,
    #[prost(string, optional, tag = "4")]
    pub topic: Option<String>,
}

#[derive(Clone, PartialEq, ::prost::Message, serde::Deserialize)]
#[serde(default)]
pub struct Room {
    #[prost(string, tag = "1")]
    pub sid: String,
    #[prost(string, tag = "2")]
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum SignalTarget {
    Publisher = 0,
    Subscriber = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum DisconnectReason {
    UnknownReason = 0,
    ClientInitiated = 1,
    DuplicateIdentity = 2,
    ServerShutdown = 3,
    ParticipantRemoved = 4,
    RoomDeleted = 5,
    StateMismatch = 6,
    JoinFailure = 7,
    Migration = 8,
    SignalClose = 9,
    RoomClosed = 10,
    UserUnavailable = 11,
    UserRejected = 12,
    SipTrunkFailure = 13,
    ConnectionTimeout = 14,
    MediaFailure = 15,
    AgentError = 16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum TrackType {
    Audio = 0,
    Video = 1,
    Data = 2,
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum EnumWire {
    Int(i32),
    Str(String),
}

fn de_enum<'de, D: Deserializer<'de>>(d: D, map: fn(&str) -> i32) -> Result<i32, D::Error> {
    match EnumWire::deserialize(d)? {
        EnumWire::Int(n) => Ok(n),
        EnumWire::Str(s) => Ok(map(&s)),
    }
}

fn de_signal_target<'de, D: Deserializer<'de>>(d: D) -> Result<i32, D::Error> {
    match EnumWire::deserialize(d)? {
        EnumWire::Int(n) => Ok(n),
        EnumWire::Str(s) => match s.as_str() {
            "PUBLISHER" => Ok(SignalTarget::Publisher as i32),
            "SUBSCRIBER" => Ok(SignalTarget::Subscriber as i32),
            _ => Err(serde::de::Error::custom("unknown signal target")),
        },
    }
}

fn de_participant_state<'de, D: Deserializer<'de>>(d: D) -> Result<i32, D::Error> {
    match EnumWire::deserialize(d)? {
        EnumWire::Int(n) => Ok(n),
        EnumWire::Str(s) => match s.as_str() {
            "JOINING" => Ok(participant_info::State::Joining as i32),
            "JOINED" => Ok(participant_info::State::Joined as i32),
            "ACTIVE" => Ok(participant_info::State::Active as i32),
            "DISCONNECTED" => Ok(participant_info::State::Disconnected as i32),
            _ => Err(serde::de::Error::custom("unknown participant state")),
        },
    }
}

fn de_track_type<'de, D: Deserializer<'de>>(d: D) -> Result<i32, D::Error> {
    de_enum(d, |s| match s {
        "AUDIO" => TrackType::Audio as i32,
        "VIDEO" => TrackType::Video as i32,
        "DATA" => TrackType::Data as i32,
        _ => 0,
    })
}

fn de_disconnect_reason<'de, D: Deserializer<'de>>(d: D) -> Result<i32, D::Error> {
    de_enum(d, |s| match s {
        "CLIENT_INITIATED" => DisconnectReason::ClientInitiated as i32,
        "DUPLICATE_IDENTITY" => DisconnectReason::DuplicateIdentity as i32,
        "SERVER_SHUTDOWN" => DisconnectReason::ServerShutdown as i32,
        "PARTICIPANT_REMOVED" => DisconnectReason::ParticipantRemoved as i32,
        "ROOM_DELETED" => DisconnectReason::RoomDeleted as i32,
        "STATE_MISMATCH" => DisconnectReason::StateMismatch as i32,
        "JOIN_FAILURE" => DisconnectReason::JoinFailure as i32,
        "MIGRATION" => DisconnectReason::Migration as i32,
        "SIGNAL_CLOSE" => DisconnectReason::SignalClose as i32,
        "ROOM_CLOSED" => DisconnectReason::RoomClosed as i32,
        "USER_UNAVAILABLE" => DisconnectReason::UserUnavailable as i32,
        "USER_REJECTED" => DisconnectReason::UserRejected as i32,
        "SIP_TRUNK_FAILURE" => DisconnectReason::SipTrunkFailure as i32,
        "CONNECTION_TIMEOUT" => DisconnectReason::ConnectionTimeout as i32,
        "MEDIA_FAILURE" => DisconnectReason::MediaFailure as i32,
        "AGENT_ERROR" => DisconnectReason::AgentError as i32,
        _ => DisconnectReason::UnknownReason as i32,
    })
}

fn de_leave_action<'de, D: Deserializer<'de>>(d: D) -> Result<i32, D::Error> {
    de_enum(d, |s| match s {
        "DISCONNECT" => leave_request::Action::Disconnect as i32,
        "RESUME" => leave_request::Action::Resume as i32,
        "RECONNECT" => leave_request::Action::Reconnect as i32,
        _ => leave_request::Action::Disconnect as i32,
    })
}
