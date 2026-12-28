//! Loopback peers for LiveKit, Egress and caption requests.
use super::common;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
    Engine,
};
use hmac::{Hmac, Mac};
use http_body_util::BodyExt;
use hyper::Response;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

pub const KEY: &str = "meet2-key";
pub const SECRET: &str = "meet2-secret-meet2-secret-meet2-secret";

pub fn sign(claims: &Value, secret: &str) -> String {
    let head = B64.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let body = B64.encode(claims.to_string());
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{head}.{body}").as_bytes());
    format!("{head}.{body}.{}", B64.encode(mac.finalize().into_bytes()))
}

/// Verifies the signature and returns the claims, or None.
pub fn verify(token: &str, secret: &str) -> Option<Value> {
    let parts: Vec<&str> = token.split('.').collect();
    let [head, body, sig] = parts[..] else {
        return None;
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(format!("{head}.{body}").as_bytes());
    mac.verify_slice(&B64.decode(sig).ok()?).ok()?;
    serde_json::from_slice(&B64.decode(body).ok()?).ok()
}

/// A webhook token as LiveKit sends it: the bare JWT with the body digest.
pub fn webhook_token(body: &[u8], key: &str, secret: &str, offset: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + offset;
    sign(
        &json!({"iss":key,"nbf":now-5,"exp":now+600,"sha256":STANDARD.encode(Sha256::digest(body))}),
        secret,
    )
}

/// Replaces a minted join token by its verified, time-independent claims.
pub fn decode_join_token(token: &str) -> Value {
    let Some(mut claims) = verify(token, SECRET) else {
        return json!({"invalid-token": token});
    };
    let o = claims.as_object_mut().unwrap();
    let (iat, nbf, exp) = (o.remove("iat"), o.remove("nbf"), o.remove("exp"));
    let (iat, nbf, exp) = (
        iat.and_then(|v| v.as_i64()).unwrap_or(0),
        nbf.and_then(|v| v.as_i64()).unwrap_or(0),
        exp.and_then(|v| v.as_i64()).unwrap_or(0),
    );
    o.insert("ttl".into(), json!(exp - nbf));
    o.insert("iat_equals_nbf".into(), json!(iat == nbf));
    let header = token.split('.').next().unwrap();
    json!({"header": serde_json::from_slice::<Value>(&B64.decode(header).unwrap()).unwrap(), "claims": claims})
}

/// Walks a response body replacing every `token` by its decoded claims.
pub fn decode_tokens(value: &mut Value) {
    match value {
        Value::Object(o) => {
            for (k, v) in o.iter_mut() {
                if k == "token" && v.is_string() {
                    *v = decode_join_token(v.as_str().unwrap());
                } else {
                    decode_tokens(v);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(decode_tokens),
        _ => {}
    }
}

// LiveKit's RoomParticipantIdentity message. The dynamic HTTP peer uses
// Twirp JSON, while the lifecycle worker uses Twirp protobuf.
#[derive(Clone, PartialEq, prost::Message)]
struct RoomParticipantIdentity {
    #[prost(string, tag = "1")]
    room: String,
    #[prost(string, tag = "2")]
    identity: String,
}

#[derive(Clone)]
pub struct Fake {
    pub addr: SocketAddr,
    calls: Arc<Mutex<Vec<Value>>>,
    fail: Arc<Mutex<Option<String>>>,
    code: Arc<Mutex<(u16, String)>>,
}

/// The egress id the fake answers a recording start with.
pub const FAKE_EGRESS: &str = "EG_meet3_fake";

impl Fake {
    /// Makes the next calls of `method` answer a twirp `not_found` error.
    pub fn fail(&self, method: Option<&str>) {
        *self.fail.lock().unwrap() = method.map(str::to_owned);
        *self.code.lock().unwrap() = (
            404,
            json!({"code":"not_found","msg":"injected"}).to_string(),
        );
    }

    /// Makes the next calls of `method` answer the given twirp error.
    pub fn fail_with(&self, method: &str, status: u16, code: &str) {
        self.reply_with(method, status, json!({"code":code,"msg":"injected"}));
    }

    pub fn reply_with(&self, method: &str, status: u16, body: Value) {
        *self.fail.lock().unwrap() = Some(method.to_owned());
        *self.code.lock().unwrap() = (status, body.to_string());
    }

    /// Everything recorded since the last drain, in arrival order.
    pub fn drain(&self) -> Vec<Value> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }

    pub async fn start() -> Fake {
        let calls: Arc<Mutex<Vec<Value>>> = Arc::default();
        let fail: Arc<Mutex<Option<String>>> = Arc::default();
        let code: Arc<Mutex<(u16, String)>> = Arc::new(Mutex::new((404, "not_found".into())));
        let (c2, f2, k2) = (calls.clone(), fail.clone(), code.clone());
        let addr = common::fake_upstream(move |req| {
            let (calls, fail, code) = (c2.clone(), f2.clone(), k2.clone());
            async move {
                let path = req.uri().path().to_owned();
                let json_request = req.method() == hyper::Method::POST
                    && req
                        .headers()
                        .get("content-type")
                        .is_some_and(|v| v == "application/json");
                let removal = req.method() == hyper::Method::POST
                    && path == "/twirp/livekit.RoomService/RemoveParticipant"
                    && req
                        .headers()
                        .get("content-type")
                        .is_some_and(|v| v == "application/protobuf");
                let auth = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.strip_prefix("Bearer "))
                    .map(str::to_owned);
                let body = req.into_body().collect().await.unwrap().to_bytes();
                let method = path.rsplit('/').next().unwrap_or("").to_owned();
                let service = path.split('/').nth(2).unwrap_or("").to_owned();
                let recorded = matches!(
                    method.as_str(),
                    "CreateRoom"
                        | "RemoveParticipant"
                        | "DeleteRoom"
                        | "StopEgress"
                        | "StartRoomCompositeEgress"
                );
                {
                    let grant = match auth.as_deref().and_then(|t| verify(t, SECRET)) {
                        Some(claims) => {
                            assert_eq!(claims["iss"], KEY, "peripheral token issuer");
                            claims["video"].clone()
                        }
                        None => json!("invalid-token"),
                    };
                    let decoded: Value = if removal {
                        use prost::Message;
                        let target = RoomParticipantIdentity::decode(body.clone())
                            .expect("valid removal request");
                        json!({"room":target.room,"identity":target.identity})
                    } else if json_request && path == format!("/twirp/{service}/{method}") {
                        serde_json::from_slice(&body).unwrap_or(Value::Null)
                    } else {
                        Value::Null
                    };
                    calls.lock().unwrap().push(json!({
                        "service": service, "method": method, "grant": grant, "body": decoded,
                    }));
                }
                let failing = recorded && fail.lock().unwrap().as_deref() == Some(method.as_str());
                let mut builder = Response::builder();
                if failing {
                    let (status, body) = code.lock().unwrap().clone();
                    builder = builder
                        .status(status)
                        .header("content-type", "application/json");
                    return builder.body(common::full(body)).unwrap();
                }
                if removal {
                    // The success message has no fields. An empty protobuf
                    // message is distinct from a JSON object on this transport.
                    return builder
                        .header("content-type", "application/protobuf")
                        .body(common::full(""))
                        .unwrap();
                }
                let result = if method == "StartRoomCompositeEgress" {
                    json!({"egressId":FAKE_EGRESS})
                } else {
                    json!({})
                };
                builder
                    .header("content-type", "application/json")
                    .body(common::full(result.to_string()))
                    .unwrap()
            }
        })
        .await;
        Fake {
            addr,
            calls,
            fail,
            code,
        }
    }
}

/// A fake ASR bot control API: records every call with its bearer token and
/// answers 200, or the injected failure.
#[derive(Clone)]
pub struct Asr {
    pub addr: SocketAddr,
    calls: Arc<Mutex<Vec<Value>>>,
    mode: Arc<Mutex<u16>>,
}

pub const ASR_TOKEN: &str = "meet3-asr";

impl Asr {
    /// 200 (default), 409 (busy) or 500 for the next calls.
    pub fn answer(&self, status: u16) {
        *self.mode.lock().unwrap() = status;
    }

    pub fn drain(&self) -> Vec<Value> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }

    pub async fn start() -> Asr {
        let calls: Arc<Mutex<Vec<Value>>> = Arc::default();
        let mode = Arc::new(Mutex::new(200u16));
        let (c2, m2) = (calls.clone(), mode.clone());
        let addr = common::fake_upstream(move |req| {
            let (calls, mode) = (c2.clone(), m2.clone());
            async move {
                let (method, path) = (req.method().to_string(), req.uri().path().to_owned());
                let auth = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(|v| {
                        if v == format!("Bearer {ASR_TOKEN}") {
                            "Bearer <asr-token>".to_owned()
                        } else {
                            v.to_owned()
                        }
                    });
                let body = req.into_body().collect().await.unwrap().to_bytes();
                let mut decoded: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                decode_tokens(&mut decoded);
                if path != "/status" {
                    calls.lock().unwrap().push(
                        json!({"method":method,"path":path,"authorization":auth,"body":decoded}),
                    );
                }
                let status = *mode.lock().unwrap();
                let body = match (path.as_str(), status) {
                    ("/status", _) => r#"{"rooms":[]}"#.to_owned(),
                    (_, 409) => r#"{"error":"busy"}"#.to_owned(),
                    _ => "{}".to_owned(),
                };
                Response::builder()
                    .status(if path == "/status" { 200 } else { status })
                    .header("content-type", "application/json")
                    .body(common::full(body))
                    .unwrap()
            }
        })
        .await;
        Asr { addr, calls, mode }
    }
}
