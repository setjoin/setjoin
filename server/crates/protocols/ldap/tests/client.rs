//! A client for the directory contract. Parse a complete LDAPMessage on
//! each receive, so malformed BER, extra controls and wrong operation tags
//! cannot be hidden by checking a byte at a fixed offset.
use super::unhex;
use bytes::BytesMut;
use ldap3_proto::{proto::*, LdapCodec};
use serde_json::Value;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::codec::{Decoder, Encoder};

pub fn result(code: LdapResultCode, message: &str) -> LdapResult {
    LdapResult {
        code,
        message: message.into(),
        matcheddn: String::new(),
        referral: vec![],
    }
}

pub fn bind(code: LdapResultCode) -> LdapOp {
    LdapOp::BindResponse(LdapBindResponse {
        res: result(code, ""),
        saslcreds: None,
    })
}

pub fn extended(code: LdapResultCode, message: &str) -> LdapOp {
    LdapOp::ExtendedResponse(LdapExtendedResponse {
        res: result(code, message),
        name: None,
        value: None,
    })
}

pub fn message(msgid: i32, op: LdapOp) -> LdapMsg {
    LdapMsg {
        msgid,
        op,
        ctrl: vec![],
    }
}

pub fn decode(step: &Value) -> LdapMsg {
    let mut raw = BytesMut::from(unhex(step["request"].as_str().unwrap()).as_slice());
    let msg = LdapCodec::default()
        .decode(&mut raw)
        .unwrap()
        .expect("incomplete LDAP request");
    assert!(raw.is_empty(), "extra bytes after request");
    msg
}

pub async fn send(stream: &mut (impl AsyncWrite + Unpin), msg: LdapMsg) {
    let mut raw = BytesMut::new();
    LdapCodec::default().encode(msg, &mut raw).unwrap();
    stream.write_all(&raw).await.unwrap();
}

pub async fn receive(stream: &mut (impl AsyncRead + Unpin)) -> LdapMsg {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut head = [0; 2];
        stream.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0], 0x30, "expected LDAPMessage");
        let mut bytes = BytesMut::from(&head[..]);
        let size = if head[1] < 128 {
            head[1] as usize
        } else {
            let n = (head[1] & 0x7f) as usize;
            assert!((1..=4).contains(&n));
            let mut big = [0u8; 4];
            stream.read_exact(&mut big[4 - n..]).await.unwrap();
            bytes.extend_from_slice(&big[4 - n..]);
            u32::from_be_bytes(big) as usize
        };
        assert!(size <= 1 << 20);
        let start = bytes.len();
        bytes.resize(start + size, 0);
        stream.read_exact(&mut bytes[start..]).await.unwrap();
        let message = LdapCodec::default()
            .decode(&mut bytes)
            .expect("invalid LDAP response BER")
            .unwrap();
        assert!(bytes.is_empty());
        message
    })
    .await
    .expect("LDAPMessage timeout")
}

pub async fn exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    name: &str,
    step: &Value,
    replies: Vec<LdapOp>,
) {
    let id = decode(step).msgid;
    assert!(id > 0);
    stream
        .write_all(&unhex(step["request"].as_str().unwrap()))
        .await
        .unwrap();
    assert!(!replies.is_empty());
    for reply in replies {
        assert_eq!(receive(stream).await, message(id, reply), "{name} response");
    }
}

/// A distinct message ID proves the stream is usable and there are no extra
/// entries or results left over from the preceding operation.
pub async fn verify_ready(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    send(
        stream,
        message(
            521,
            LdapOp::BindRequest(LdapBindRequest {
                version: 3,
                dn: String::new(),
                cred: LdapBindCred::Simple(String::new()),
            }),
        ),
    )
    .await;
    assert_eq!(
        receive(stream).await,
        message(521, bind(LdapResultCode::InappropriateAuthentication))
    );
}
