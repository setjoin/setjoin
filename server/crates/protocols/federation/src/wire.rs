//! The s2s wire: a 4-byte big-endian length prefix followed by a JSON frame
//! of up to 16 MiB. The header is a closed object. The content remains
//! opaque, including the original numeric literals, until its handler runs.

use serde::{Deserialize, Deserializer};
use serde_json::{value::RawValue, Error as JsonError};
use setjoin_contracts::json::{json_text, parse_json, Object};
use std::fmt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const KIND_HELLO: &str = "hello";
pub const KIND_MSG: &str = "msg";
pub const KIND_RECEIPT: &str = "receipt";
pub const KIND_ACK: &str = "ack";
pub const KIND_REPLAY_REQ: &str = "replay_req";
pub const KIND_EPHEMERAL: &str = "ephemeral";

pub const MAX_FRAME_LEN: usize = 16 << 20;

#[derive(Debug)]
pub enum WireError {
    Io(std::io::Error),
    TooLong(usize),
    Json(JsonError),
}
impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Io(e) => write!(f, "federation: wire io: {e}"),
            WireError::TooLong(n) => {
                write!(
                    f,
                    "federation: frame length {n} exceeds max {MAX_FRAME_LEN}"
                )
            }
            WireError::Json(e) => write!(f, "federation: unmarshal frame: {e}"),
        }
    }
}
impl std::error::Error for WireError {}
impl From<std::io::Error> for WireError {
    fn from(e: std::io::Error) -> Self {
        WireError::Io(e)
    }
}
impl From<JsonError> for WireError {
    fn from(e: JsonError) -> Self {
        WireError::Json(e)
    }
}

/// Preserve an explicit JSON null as a payload. An omitted field is None.
fn raw_payload<'de, D: Deserializer<'de>>(decoder: D) -> Result<Option<Vec<u8>>, D::Error> {
    let raw = <&'de RawValue>::deserialize(decoder)?;
    Ok(Some(raw.get().as_bytes().to_vec()))
}

pub(crate) fn push_string(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(
        serde_json::Value::String(text.to_owned())
            .to_string()
            .as_bytes(),
    );
}

/// The wire envelope. `payload` is the raw JSON bytes (`None` when absent).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Frame {
    pub kind: String,
    #[serde(default)]
    pub stanza_id: String,
    #[serde(default, deserialize_with = "raw_payload")]
    pub payload: Option<Vec<u8>>,
}

impl Frame {
    pub fn new(kind: &str, stanza_id: &str, payload: Option<Vec<u8>>) -> Self {
        Frame {
            kind: kind.to_string(),
            stanza_id: stanza_id.to_string(),
            payload,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.payload.as_ref().map_or(0, Vec::len));
        out.extend_from_slice(b"{\"kind\":");
        push_string(&mut out, &self.kind);
        if !self.stanza_id.is_empty() {
            out.extend_from_slice(b",\"stanzaId\":");
            push_string(&mut out, &self.stanza_id);
        }
        if let Some(p) = self.payload.as_ref().filter(|p| !p.is_empty()) {
            out.extend_from_slice(b",\"payload\":");
            out.extend_from_slice(p);
        }
        out.push(b'}');
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, JsonError> {
        parse_json::<Object<Self>>(body).map(|object| object.0)
    }
}

/// Write one length-prefixed frame (a single write so a frame is never
/// interleaved by a concurrent writer that holds the stream lock).
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, f: &Frame) -> Result<(), WireError> {
    if let Some(payload) = f.payload.as_ref().filter(|p| !p.is_empty()) {
        if payload.len() > MAX_FRAME_LEN {
            return Err(WireError::TooLong(payload.len()));
        }
        json_text(payload)?;
    }
    let body = f.encode();
    if body.len() > MAX_FRAME_LEN {
        return Err(WireError::TooLong(body.len()));
    }
    let mut buf = Vec::with_capacity(4 + body.len());
    buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
    buf.extend_from_slice(&body);
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Frame, WireError> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).await?;
    let n = u32::from_be_bytes(hdr) as usize;
    if n > MAX_FRAME_LEN {
        return Err(WireError::TooLong(n));
    }
    let mut body = vec![0u8; n];
    r.read_exact(&mut body).await?;
    Ok(Frame::decode(&body)?)
}

/// The first frame of every stream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Hello {
    pub from_domain: String,
    #[serde(default = "version_one")]
    pub ver: i64,
    #[serde(default)]
    pub caps: Vec<String>,
    #[serde(default)]
    pub resume_from_seq: i64,
}

fn version_one() -> i64 {
    1
}

impl Hello {
    pub fn new(from_domain: &str) -> Self {
        Hello {
            from_domain: from_domain.to_string(),
            ver: 1,
            ..Default::default()
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut o = b"{\"fromDomain\":".to_vec();
        push_string(&mut o, &self.from_domain);
        o.extend_from_slice(format!(",\"ver\":{}", self.ver).as_bytes());
        if !self.caps.is_empty() {
            o.extend_from_slice(b",\"caps\":[");
            for (i, c) in self.caps.iter().enumerate() {
                if i > 0 {
                    o.push(b',');
                }
                push_string(&mut o, c);
            }
            o.push(b']');
        }
        o.extend_from_slice(format!(",\"resumeFromSeq\":{}}}", self.resume_from_seq).as_bytes());
        o
    }
    pub fn frame(&self) -> Frame {
        Frame::new(KIND_HELLO, "", Some(self.encode()))
    }
    pub fn decode(payload: Option<&[u8]>) -> Result<Self, JsonError> {
        parse_json::<Object<Self>>(payload.unwrap_or_default()).map(|object| object.0)
    }
}

/// The `msg` payload: the per-peer sequence number plus opaque content.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MsgEnvelope {
    pub peer_seq: i64,
    pub content_type: String,
    #[serde(default, deserialize_with = "raw_payload")]
    pub payload: Option<Vec<u8>>,
}

impl MsgEnvelope {
    pub fn encode(&self) -> Vec<u8> {
        let mut o = format!("{{\"peerSeq\":{},\"contentType\":", self.peer_seq).into_bytes();
        push_string(&mut o, &self.content_type);
        o.extend_from_slice(b",\"payload\":");
        match self.payload.as_ref().filter(|p| !p.is_empty()) {
            Some(p) => o.extend_from_slice(p),
            None => o.extend_from_slice(b"null"),
        }
        o.push(b'}');
        o
    }
    pub fn decode(payload: Option<&[u8]>) -> Result<Self, JsonError> {
        parse_json::<Object<Self>>(payload.unwrap_or_default()).map(|object| object.0)
    }
}

/// `{"peerSeq":N}`: the ack / replay_req / receipt payload.
pub fn encode_seq(peer_seq: i64) -> Vec<u8> {
    format!("{{\"peerSeq\":{peer_seq}}}").into_bytes()
}

pub fn decode_seq(payload: Option<&[u8]>) -> Result<i64, JsonError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Sequence {
        peer_seq: i64,
    }

    Ok(parse_json::<Object<Sequence>>(payload.unwrap_or_default())?
        .0
        .peer_seq)
}

/// The content-free stand-in stored for payloads that must never be kept.
pub fn encode_redacted(content_type: &str, bytes: usize) -> Vec<u8> {
    let mut o = b"{\"redacted\":true,\"contentType\":".to_vec();
    push_string(&mut o, content_type);
    o.extend_from_slice(format!(",\"bytes\":{bytes}}}").as_bytes());
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn malformed_raw_payload_is_rejected_before_writing() {
        // No prefix may be committed before the payload has been validated.
        let mut bytes = Vec::new();
        let result = write_frame(
            &mut bytes,
            &Frame::new(KIND_MSG, "bad", Some(b"{".to_vec())),
        )
        .await;
        assert!(result.is_err());
        assert!(bytes.is_empty());
    }

    #[tokio::test]
    async fn oversized_payload_is_refused_before_json_processing_or_io() {
        let mut bytes = Vec::new();
        let result = write_frame(
            &mut bytes,
            &Frame::new(KIND_MSG, "large", Some(vec![b'x'; MAX_FRAME_LEN + 1])),
        )
        .await;
        assert!(matches!(result, Err(WireError::TooLong(_))));
        assert!(bytes.is_empty());
        let mut header = &((MAX_FRAME_LEN + 1) as u32).to_be_bytes()[..];
        assert!(matches!(
            read_frame(&mut header).await,
            Err(WireError::TooLong(_))
        ));
    }

    #[test]
    fn json_controls_are_escaped_but_line_separators_stay_utf8() {
        let frame = Frame::new(KIND_ACK, "a<b>&\"\\\n\u{1}\u{2028}\u{2029}é", None);
        let body = String::from_utf8(frame.encode()).unwrap();
        assert!(body.contains("a<b>&\\\"\\\\\\n\\u0001\u{2028}\u{2029}é"));
        assert_eq!(Frame::decode(body.as_bytes()).unwrap(), frame);
    }

    #[test]
    fn frames_emit_utf8_json_without_html_escapes() {
        let f = Frame::new(KIND_ACK, "s<1>", Some(encode_seq(3)));
        assert_eq!(
            String::from_utf8(f.encode()).unwrap(),
            r#"{"kind":"ack","stanzaId":"s<1>","payload":{"peerSeq":3}}"#
        );
        assert_eq!(
            String::from_utf8(Hello::new("a.test").frame().encode()).unwrap(),
            r#"{"kind":"hello","payload":{"fromDomain":"a.test","ver":1,"resumeFromSeq":0}}"#
        );
    }

    #[test]
    fn frames_require_exact_unambiguous_object_members() {
        let f = Frame::decode(br#"{"kind":"msg","payload": {"a": 1}}"#).unwrap();
        assert_eq!(f.kind, "msg");
        assert_eq!(f.payload.as_deref(), Some(&b"{\"a\": 1}"[..]));
        for invalid in [
            r#"{"KIND":"msg"}"#,
            r#"{"Kind":"hello"}"#,
            r#"{"kind":"msg","stanzaId":null}"#,
            r#"{"kind":"msg","extra":true}"#,
            r#"{"kind":"msg","kind":"ack"}"#,
            r#"{"kind":"msg","payload":{"id":1,"\u0069d":2}}"#,
            r#"{"kind":"msg","payload":"\ud800"}"#,
            r#"{"kind":"msg","stanzaId":"\uDC00"}"#,
            r#"{"kind":1}"#,
            r#"{"kind":"msg"} {}"#,
            r#"["msg"]"#,
            "null",
            "{}",
            "[]",
        ] {
            assert!(Frame::decode(invalid.as_bytes()).is_err(), "{invalid}");
        }
        assert!(Frame::decode(b"{\"kind\":\"m\xe2\x82x\"}").is_err());
        assert!(Frame::decode(b"{\"kind\":\"msg\",\"payload\":\"\xff\"}").is_err());
    }

    #[test]
    fn only_named_handshake_and_sequence_fields_are_accepted() {
        for p in [
            r#"{"FromDomain":"alpha.test","ver":1}"#,
            r#"{"fromDomain":"alpha.test","ver":1,"VER":2}"#,
            r#"{"fromDomain":"alpha.test","caps":[null]}"#,
            r#"{"fromDomain":"alpha.test","ver":null}"#,
            r#"["alpha.test",1]"#,
            "null",
        ] {
            assert!(Hello::decode(Some(p.as_bytes())).is_err(), "{p}");
        }
        for p in [
            r#"{"peerSeq":0,"peerSeq":1}"#,
            r#"{"PeerSeq":1}"#,
            r#"{"peerSeq":null}"#,
            r#"{"peerSeq":1.5}"#,
            "{}",
            "null",
            "[1]",
        ] {
            assert!(decode_seq(Some(p.as_bytes())).is_err(), "{p}");
        }
        assert_eq!(decode_seq(Some(br#"{"peerSeq":0}"#)).unwrap(), 0);
    }

    #[test]
    fn missing_or_null_payloads() {
        assert!(Hello::decode(None).is_err());
        assert!(Hello::decode(Some(b"null")).is_err());
        let e = MsgEnvelope::decode(Some(br#"{"peerSeq":2,"contentType":"x","payload":null}"#))
            .unwrap();
        assert_eq!(e.payload.as_deref(), Some(&b"null"[..]));
        assert!(MsgEnvelope::decode(Some(br#"{"peerSeq":1.5}"#)).is_err());
    }

    #[test]
    fn opaque_payload_keeps_number_precision_and_valid_unicode() {
        let payload = br#"{ "a" : "x y<" , "b" : [1, 2] }"#;
        let encoded = Frame::new(KIND_MSG, "", Some(payload.to_vec())).encode();
        assert_eq!(
            encoded,
            br#"{"kind":"msg","payload":{ "a" : "x y<" , "b" : [1, 2] }}"#
        );
        let bytes =
            r#"{"kind":"msg","payload":{"n":123456789012345678901234567890,"html":"😀<b>&"}}"#
                .as_bytes();
        let frame = Frame::decode(bytes).unwrap();
        assert_eq!(frame.encode(), bytes);
    }
}
