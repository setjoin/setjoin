//! F13 peripherals (#286): LiveKit access tokens, RoomService and Egress calls,
//! and webhook verification. LiveKit, Egress and the ASR bot are never
//! authority stores: every call here follows a committed reducer decision and
//! a failure is reported, never allowed to roll the decision back.
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

/// Go's `authenticatedAdmissionTTL`: a second cap at the sole JWT mint seam.
const AUTHENTICATED_TTL: i64 = 60;
/// Go's `tokenLeeway` for webhook token validation.
const LEEWAY: u64 = 60;
/// Go's `webhookMaxBodyBytes`.
pub const WEBHOOK_MAX_BODY: usize = 1 << 20;
// Bound decoded bytes, including chunked and compressed peer responses.
const MAX_SIDECAR_BODY: usize = 4 << 20;

async fn sidecar_body(mut response: reqwest::Response) -> Result<bytes::Bytes, ()> {
    if response.status() == reqwest::StatusCode::PARTIAL_CONTENT
        || response
            .headers()
            .contains_key(reqwest::header::CONTENT_RANGE)
        || response
            .content_length()
            .is_some_and(|length| length > MAX_SIDECAR_BODY as u64)
    {
        return Err(());
    }
    let mut body = bytes::BytesMut::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if chunk.len() > MAX_SIDECAR_BODY - body.len() {
            return Err(());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.freeze())
}

/// Go's `meet.Config` read from the process environment.
#[derive(Clone)]
pub struct LiveKit {
    key: String,
    secret: String,
    url: String,
    egress_enabled: bool,
    captions_configured: bool,
    asr_url: String,
    asr_token: String,
    s3: EgressS3,
    client: Option<reqwest::Client>,
}

/// Both signaling and recording may use plaintext only on loopback.
pub(crate) fn valid_sidecar_authority(authority: &hyper::http::uri::Authority, tls: bool) -> bool {
    let host = authority.host();
    if host.is_empty()
        || authority.as_str().contains('@')
        || (authority.as_str() != host && authority.port_u16().unwrap_or(0) == 0)
    {
        return false;
    }
    tls || host.eq_ignore_ascii_case("localhost")
        || host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host)
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Staging sink for recording starts. The empty default disables submission.
#[derive(Clone, Default)]
pub struct EgressS3 {
    access_key: String,
    secret_key: String,
    endpoint: String,
    bucket: String,
}

impl EgressS3 {
    /// Compose the S3 endpoint URL without double-prepending a scheme when
    /// `S3_ENDPOINT` already carries `http://` or `https://` (#178).
    pub fn from_values(
        endpoint: &str,
        secure: bool,
        access_key: &str,
        secret_key: &str,
        bucket: &str,
    ) -> Self {
        let endpoint = if endpoint.contains("://") {
            endpoint.to_owned()
        } else {
            format!("{}{endpoint}", if secure { "https://" } else { "http://" })
        };
        let Ok(uri) = endpoint.parse::<hyper::Uri>() else {
            return Self::default();
        };
        let tls = match uri.scheme_str() {
            Some(scheme) if scheme.eq_ignore_ascii_case("https") => true,
            Some(scheme) if scheme.eq_ignore_ascii_case("http") => false,
            _ => return Self::default(),
        };
        if !uri
            .authority()
            .is_some_and(|authority| valid_sidecar_authority(authority, tls))
        {
            return Self::default();
        }
        Self {
            access_key: access_key.into(),
            secret_key: secret_key.into(),
            endpoint,
            bucket: bucket.into(),
        }
    }

    /// Match the object store's precedence, including the MINIO_SECURE override.
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let value = |name: &str, legacy: &str, default: &str| {
            lookup(name)
                .filter(|s| !s.is_empty())
                .or_else(|| lookup(legacy).filter(|s| !s.is_empty()))
                .unwrap_or_else(|| default.into())
        };
        let secure = matches!(
            value("MINIO_SECURE", "S3_SECURE", "false").as_str(),
            "true" | "True" | "TRUE" | "1" | "t" | "T"
        );
        let local = format!("{}:9000", std::net::Ipv4Addr::LOCALHOST);
        Self::from_values(
            &value("S3_ENDPOINT", "MINIO_ENDPOINT", &local),
            secure,
            &value("S3_ACCESS_KEY", "MINIO_ACCESS_KEY", ""),
            &value("S3_SECRET_KEY", "MINIO_SECRET_KEY", ""),
            &value("S3_BUCKET", "MINIO_BUCKET", "mailblobs"),
        )
    }
}

/// How an Egress or ASR call failed; `Busy` is the capacity refusal Go
/// surfaces as its own problem type.
#[derive(Debug, PartialEq)]
pub enum PeripheralError {
    Busy,
    Failed,
}

/// An opaque failure to issue a grant, process a webhook or complete a sidecar call.
#[derive(Debug, Eq, PartialEq)]
pub struct LiveKitError;

impl From<()> for LiveKitError {
    fn from((): ()) -> Self {
        Self
    }
}

impl LiveKit {
    pub fn new(
        key: &str,
        secret: &str,
        url: &str,
        egress_enabled: bool,
        captions_configured: bool,
    ) -> Self {
        setjoin_tls::install_default_provider();
        Self {
            key: key.into(),
            secret: secret.into(),
            url: url.into(),
            egress_enabled,
            captions_configured,
            asr_url: String::new(),
            asr_token: String::new(),
            s3: EgressS3::default(),
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .ok(),
        }
    }

    pub fn from_env() -> Self {
        let get = |k: &str| std::env::var(k).unwrap_or_default();
        Self::new(
            &get("LIVEKIT_API_KEY"),
            &get("LIVEKIT_API_SECRET"),
            &get("LIVEKIT_URL"),
            get("MEET_EGRESS_ENABLED") == "true",
            !get("ASR_URL").is_empty(),
        )
        .with_s3(EgressS3::from_env())
        .with_asr_if_set(&get("ASR_URL"), &get("ASR_TOKEN"))
    }

    pub fn with_s3(mut self, s3: EgressS3) -> Self {
        self.s3 = s3;
        self
    }

    /// The asrbot control API (Go's `ASR_URL` and `ASR_TOKEN`).
    pub fn with_asr(mut self, url: &str, token: &str) -> Self {
        self.asr_url = url.trim_end_matches('/').into();
        self.asr_token = token.into();
        self.captions_configured = true;
        self
    }

    fn with_asr_if_set(self, url: &str, token: &str) -> Self {
        if url.is_empty() {
            self
        } else {
            self.with_asr(url, token)
        }
    }

    pub fn unconfigured() -> Self {
        Self::new("", "", "", false, false)
    }

    /// All three LIVEKIT_* values are set and the HTTP client is available.
    pub fn configured(&self) -> bool {
        self.client.is_some()
            && !self.key.is_empty()
            && !self.secret.is_empty()
            && !self.url.is_empty()
    }

    /// Go builds an `EgressController` only when configured and enabled.
    pub fn egress(&self) -> bool {
        self.configured() && self.egress_enabled
    }

    /// Go's `h.captions != nil`.
    pub fn captions_configured(&self) -> bool {
        self.captions_configured
    }

    fn http_url(&self) -> String {
        if let Some(rest) = self.url.strip_prefix("wss://") {
            format!("https://{rest}")
        } else if let Some(rest) = self.url.strip_prefix("ws://") {
            format!("http://{rest}")
        } else {
            self.url.clone()
        }
    }

    fn client(&self) -> Result<&reqwest::Client, ()> {
        self.client.as_ref().ok_or(())
    }

    fn sign(&self, claims: &Value) -> Result<String, ()> {
        if self.key.is_empty() || self.secret.is_empty() {
            return Err(());
        }
        let head = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let body = URL_SAFE_NO_PAD.encode(claims.to_string());
        let mut mac = HmacSha256::new_from_slice(self.secret.as_bytes()).map_err(|_| ())?;
        mac.update(format!("{head}.{body}").as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        Ok(format!("{head}.{body}.{sig}"))
    }

    fn registered(
        &self,
        subject: &str,
        valid_for: i64,
    ) -> Result<(serde_json::Map<String, Value>, i64), ()> {
        let now = now();
        let expires = now.checked_add(valid_for).ok_or(())?;
        let mut m = serde_json::Map::new();
        m.insert("iss".into(), json!(self.key));
        if !subject.is_empty() {
            m.insert("sub".into(), json!(subject));
        }
        m.insert("iat".into(), json!(now));
        m.insert("nbf".into(), json!(now));
        m.insert("exp".into(), json!(expires));
        Ok((m, expires))
    }

    /// Go's `MintToken`: the reducer-composed grant spec translated to a
    /// LiveKit join token. `roomCreate` and `recorder` cannot be expressed.
    pub fn mint(&self, spec: &GrantSpec) -> Result<(String, String), LiveKitError> {
        let mut ttl = spec.ttl_seconds;
        if spec.identity.starts_with("u:") {
            ttl = ttl.min(AUTHENTICATED_TTL);
        }
        if ttl < 1 || spec.room.trim().is_empty() || spec.identity.trim().is_empty() {
            return Err(LiveKitError);
        }
        let (mut claims, expires) = self.registered(&spec.identity, ttl)?;
        let expires = jiff::Timestamp::from_second(expires).map_err(|_| LiveKitError)?;
        claims.insert("identity".into(), json!(spec.identity));
        if !spec.name.is_empty() {
            claims.insert("name".into(), json!(spec.name));
        }
        let mut video = serde_json::Map::new();
        video.insert("roomJoin".into(), json!(true));
        video.insert("room".into(), json!(spec.room));
        video.insert("canPublish".into(), json!(spec.can_publish));
        video.insert("canSubscribe".into(), json!(spec.can_subscribe));
        video.insert("canPublishData".into(), json!(spec.can_publish_data));
        // Pinned false: a participant can never rewrite the trust label.
        video.insert("canUpdateOwnMetadata".into(), json!(false));
        if spec.room_admin {
            video.insert("roomAdmin".into(), json!(true));
        }
        if spec.hidden {
            video.insert("hidden".into(), json!(true));
        }
        claims.insert("video".into(), Value::Object(video));
        if spec.external {
            claims.insert("attributes".into(), json!({"setjoin.external":"true"}));
        }
        let token = self.sign(&Value::Object(claims))?;
        Ok((token, expires.to_string()))
    }

    async fn twirp_call(
        &self,
        service: &str,
        method: &str,
        grant: Value,
        body: Value,
    ) -> Result<Value, PeripheralError> {
        let bytes = self.twirp_bytes(service, method, grant, body).await?;
        setjoin_http_wire::input::parse_json(&bytes).map_err(|_| PeripheralError::Failed)
    }

    /// One JSON twirp call; the error says whether the service reported
    /// capacity exhaustion (the twirp `resource_exhausted`/`unavailable` codes).
    async fn twirp_bytes(
        &self,
        service: &str,
        method: &str,
        grant: Value,
        body: Value,
    ) -> Result<bytes::Bytes, PeripheralError> {
        let (mut claims, _) = self
            .registered("", 6 * 3600)
            .map_err(|()| PeripheralError::Failed)?;
        claims.insert("video".into(), grant);
        let token = self
            .sign(&Value::Object(claims))
            .map_err(|()| PeripheralError::Failed)?;
        let response = self
            .client()
            .map_err(|()| PeripheralError::Failed)?
            .post(format!(
                "{}/twirp/livekit.{service}/{method}",
                self.http_url().trim_end_matches('/')
            ))
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .map_err(|_| PeripheralError::Failed)?;
        let status = response.status();
        let json = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("json"));
        let bytes = sidecar_body(response)
            .await
            .map_err(|_| PeripheralError::Failed)?;
        if status == reqwest::StatusCode::OK {
            return Ok(bytes);
        }
        Err(twirp_error(status.as_u16(), json, &bytes))
    }

    /// Go's `StartRoomComposite`: one grid-layout MP4 file output to the
    /// staging S3 sink. Returns the egress id.
    pub async fn start_room_composite(
        &self,
        room: &str,
        staging_key: &str,
    ) -> Result<String, PeripheralError> {
        if self.s3.endpoint.is_empty() {
            return Err(PeripheralError::Failed);
        }
        let out = self
            .twirp_call(
                "Egress",
                "StartRoomCompositeEgress",
                json!({"roomRecord":true}),
                json!({
                    "roomName": room,
                    "layout": "grid",
                    "fileOutputs": [{
                        "fileType": "MP4",
                        "filepath": staging_key,
                        "s3": {
                            "accessKey": self.s3.access_key,
                            "secret": self.s3.secret_key,
                            "region": "us-east-1",
                            "endpoint": self.s3.endpoint,
                            "bucket": self.s3.bucket,
                            "forcePathStyle": true,
                        }
                    }]
                }),
            )
            .await?;
        let (id, active, _) = egress_entry(&out).map_err(|()| PeripheralError::Failed)?;
        let room_name = out.get("roomName").or_else(|| out.get("room_name"));
        if !active
            || out
                .get("status")
                .is_some_and(|status| status == "EGRESS_ENDING" || status == 2)
            || out.get("error").is_some_and(|e| e.as_str() != Some(""))
            || room_name.is_some_and(|r| r.as_str() != Some(room))
        {
            return Err(PeripheralError::Failed);
        }
        Ok(id)
    }

    async fn asr(&self, path: &str, body: Value) -> Result<u16, ()> {
        let mut request = self
            .client()?
            .post(format!("{}{path}", self.asr_url))
            .header("content-type", "application/json")
            .body(body.to_string());
        if !self.asr_token.is_empty() {
            request = request.bearer_auth(&self.asr_token);
        }
        request
            .send()
            .await
            .map(|r| r.status().as_u16())
            .map_err(|_| ())
    }

    /// Go's `captions.Start`: 409 is the bot's capacity refusal.
    pub async fn captions_start(&self, room: &str, token: &str) -> Result<(), PeripheralError> {
        match self.asr("/start", json!({"room":room,"token":token})).await {
            Ok(200) => Ok(()),
            Ok(409) => Err(PeripheralError::Busy),
            _ => Err(PeripheralError::Failed),
        }
    }

    /// Go's `captions.Stop`.
    pub async fn captions_stop(&self, room: &str) -> Result<(), LiveKitError> {
        match self.asr("/stop", json!({"room":room})).await {
            Ok(200) => Ok(()),
            _ => Err(LiveKitError),
        }
    }

    /// Idempotently pre-creates a room (auto-create is off in livekit.yaml).
    pub async fn create_room(
        &self,
        room: &str,
        empty: u32,
        departure: u32,
    ) -> Result<(), LiveKitError> {
        let out = self
            .twirp_call(
                "RoomService",
                "CreateRoom",
                json!({"roomCreate":true}),
                json!({"name":room,"emptyTimeout":empty,"departureTimeout":departure}),
            )
            .await
            .map_err(|_| LiveKitError)?;
        if out.as_object().is_some_and(|fields| fields.is_empty()) {
            return Ok(());
        }
        let name = identifier(out.get("name").ok_or(LiveKitError)?)?;
        (name == room && out.get("code").is_none())
            .then_some(())
            .ok_or(LiveKitError)
    }

    async fn evict(&self, method: &str, room: &str, body: Value) -> Result<(), LiveKitError> {
        let grant = json!({"roomAdmin":true,"room":room});
        match self.twirp_call("RoomService", method, grant, body).await {
            Ok(Value::Object(fields)) if fields.is_empty() => Ok(()),
            _ => Err(LiveKitError),
        }
    }

    /// The kick/assign eviction call.
    pub async fn remove_participant(&self, room: &str, identity: &str) -> Result<(), LiveKitError> {
        let body = json!({"room":room,"identity":identity});
        self.evict("RemoveParticipant", room, body).await
    }

    /// The end/close eviction call (#176: signed with room-scoped `roomAdmin`).
    pub async fn delete_room(&self, room: &str) -> Result<(), LiveKitError> {
        self.evict("DeleteRoom", room, json!({"room":room})).await
    }

    pub async fn stop_egress(&self, egress_id: &str) -> Result<(), LiveKitError> {
        let out = self
            .twirp_call(
                "Egress",
                "StopEgress",
                json!({"roomRecord":true}),
                json!({"egressId":egress_id}),
            )
            .await
            .map_err(|_| LiveKitError)?;
        if out.as_object().is_some_and(|fields| fields.is_empty()) {
            return Ok(());
        }
        let (id, _, _) = egress_entry(&out)?;
        (id == egress_id).then_some(()).ok_or(LiveKitError)
    }

    /// Go's `ListRooms`: every room name live on the SFU.
    pub async fn list_rooms(&self) -> Result<Vec<String>, LiveKitError> {
        let out = self
            .twirp_call(
                "RoomService",
                "ListRooms",
                json!({"roomList":true}),
                json!({}),
            )
            .await
            .map_err(|_| LiveKitError)?;
        names(&out, "rooms", "name").map_err(|_| LiveKitError)
    }

    /// Go's `ListParticipants`: identities connected to one room.
    pub async fn list_participants(&self, room: &str) -> Result<Vec<String>, LiveKitError> {
        let out = self
            .twirp_call(
                "RoomService",
                "ListParticipants",
                json!({"roomAdmin":true,"room":room}),
                json!({"room":room}),
            )
            .await
            .map_err(|_| LiveKitError)?;
        names(&out, "participants", "identity").map_err(|_| LiveKitError)
    }

    /// Go's `ListEgress` projection: `(egress id, active, start unix ns)`. The
    /// start falls back to `updatedAt` while the pipeline has not gone active.
    pub async fn list_egress(&self) -> Result<Vec<(String, bool, i64)>, LiveKitError> {
        let out = self
            .twirp_call(
                "Egress",
                "ListEgress",
                json!({"roomRecord":true}),
                json!({}),
            )
            .await
            .map_err(|_| LiveKitError)?;
        let entries = proto_list(&out, "items")?
            .iter()
            .map(egress_entry)
            .collect::<Result<Vec<_>, _>>()?;
        unique(entries, |entry| &entry.0).map_err(|_| LiveKitError)
    }

    /// The bot probes its own configured FunASR endpoint with the recognition dialer.
    pub async fn captions_ready(&self) -> Result<(), LiveKitError> {
        let response = self
            .client()?
            .get(format!("{}/readyz", self.asr_url))
            .bearer_auth(&self.asr_token)
            .send()
            .await
            .map_err(|_| LiveKitError)?;
        (response.status().as_u16() == 200)
            .then_some(())
            .ok_or(LiveKitError)
    }

    /// Go's `httpCaptionsClient.Status`: rooms the bot is captioning.
    pub async fn captions_status(&self) -> Result<Vec<String>, LiveKitError> {
        let mut request = self.client()?.get(format!("{}/status", self.asr_url));
        if !self.asr_token.is_empty() {
            request = request.bearer_auth(&self.asr_token);
        }
        let response = request.send().await.map_err(|_| LiveKitError)?;
        if response.status().as_u16() != 200 {
            return Err(LiveKitError);
        }
        let bytes = sidecar_body(response).await?;
        caption_rooms(&bytes).map_err(|_| LiveKitError)
    }

    /// Go's `webhook.Receive`: HS256 token from the configured key pair
    /// (issuer match, one minute of leeway) whose `sha256` claim is the
    /// base64 digest of the exact body.
    pub fn verify_webhook(&self, authorization: Option<&str>, body: &[u8]) -> bool {
        let Some(raw) = authorization.filter(|v| !v.is_empty()) else {
            return false;
        };
        if self.key.is_empty() || self.secret.is_empty() {
            return false;
        }
        let parts: Vec<&str> = raw.split('.').collect();
        let [head, payload, signature] = parts[..] else {
            return false;
        };
        let decode = |s: &str| URL_SAFE_NO_PAD.decode(s).ok();
        let (Some(head_raw), Some(payload_raw), Some(signature_raw)) =
            (decode(head), decode(payload), decode(signature))
        else {
            return false;
        };
        let Ok(header) = setjoin_http_wire::input::parse_json::<Value>(&head_raw) else {
            return false;
        };
        if header.get("alg").and_then(Value::as_str) != Some("HS256") {
            return false;
        }
        let Ok(claims) = setjoin_http_wire::input::parse_json::<Value>(&payload_raw) else {
            return false;
        };
        if claims.get("iss").and_then(Value::as_str) != Some(self.key.as_str()) {
            return false;
        }
        let Ok(mut mac) = HmacSha256::new_from_slice(self.secret.as_bytes()) else {
            return false;
        };
        mac.update(format!("{head}.{payload}").as_bytes());
        if mac.verify_slice(&signature_raw).is_err() {
            return false;
        }
        let at = now() as u64;
        let numeric = |name: &str| -> Result<Option<f64>, ()> {
            match claims.get(name) {
                None => Ok(None),
                Some(v) => v.as_f64().map(Some).ok_or(()),
            }
        };
        let (Ok(exp), Ok(nbf)) = (numeric("exp"), numeric("nbf")) else {
            return false;
        };
        if exp.is_some_and(|e| (at.saturating_sub(LEEWAY) as f64) >= e) {
            return false;
        }
        if nbf.is_some_and(|n| ((at + LEEWAY) as f64) < n) {
            return false;
        }
        let digest = STANDARD.encode(Sha256::digest(body));
        let claimed = claims.get("sha256").and_then(Value::as_str).unwrap_or("");
        // Equal-length comparison without early exit; the digest is public.
        claimed.len() == digest.len()
            && claimed
                .bytes()
                .zip(digest.bytes())
                .fold(0u8, |a, (x, y)| a | (x ^ y))
                == 0
    }
}

/// The twirp client's error classification: a JSON body naming a valid twirp
/// code wins, otherwise the HTTP status is mapped as an intermediary's.
fn twirp_error(status: u16, json: bool, body: &[u8]) -> PeripheralError {
    const CODES: [&str; 18] = [
        "canceled",
        "unknown",
        "invalid_argument",
        "malformed",
        "deadline_exceeded",
        "not_found",
        "bad_route",
        "already_exists",
        "permission_denied",
        "unauthenticated",
        "resource_exhausted",
        "failed_precondition",
        "aborted",
        "out_of_range",
        "unimplemented",
        "internal",
        "unavailable",
        "dataloss",
    ];
    let named = json
        .then(|| serde_json::from_slice::<Value>(body).ok())
        .flatten()
        .and_then(|v| v.get("code").and_then(Value::as_str).map(str::to_owned));
    let busy = match named {
        Some(code) if CODES.contains(&code.as_str()) => {
            code == "resource_exhausted" || code == "unavailable"
        }
        Some(_) => false,
        None => matches!(status, 429 | 502 | 503 | 504),
    };
    if busy {
        PeripheralError::Busy
    } else {
        PeripheralError::Failed
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The reducer-composed grant spec (Go's `grantSpec`); case-insensitive keys
/// and last-duplicate-wins are `encoding/json` behaviour the reducer's fixed
/// camelCase output never exercises.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct GrantSpec {
    pub room: String,
    pub identity: String,
    pub name: String,
    pub can_publish: bool,
    pub can_subscribe: bool,
    pub can_publish_data: bool,
    pub room_admin: bool,
    pub hidden: bool,
    pub ttl_seconds: i64,
    pub external: bool,
    pub recording_active: bool,
}

/// Facts Go's receiver reads from a verified webhook (the rest of the
/// `WebhookEvent` message is discarded, as `DiscardUnknown` does).
pub struct WebhookEvent {
    pub event: String,
    pub room: String,
    /// `Some` when the participant message is present, even with no identity.
    pub participant: Option<String>,
    pub egress: Option<EgressInfo>,
}

pub struct EgressInfo {
    pub egress_id: String,
    pub room_name: String,
    /// protojson of the fields the recording reducer reads.
    pub info_json: String,
}

type Pairs = Vec<(String, Box<serde_json::value::RawValue>)>;

fn object(raw: &str) -> Result<Option<Pairs>, ()> {
    if raw == "null" {
        return Ok(None);
    }
    let mut d = serde_json::Deserializer::from_str(raw);
    struct Strict;
    impl<'de> serde::de::Visitor<'de> for Strict {
        type Value = Pairs;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<Pairs, M::Error> {
            let mut out = Vec::new();
            while let Some(k) = map.next_key::<String>()? {
                out.push((k, map.next_value()?));
            }
            Ok(out)
        }
    }
    let pairs = serde::Deserializer::deserialize_map(&mut d, Strict).map_err(|_| ())?;
    d.end().map_err(|_| ())?;
    Ok(Some(pairs))
}

/// Looks a field up by its JSON or proto name; two spellings of one field,
/// or one repeated, are protojson's "duplicate field" error.
fn field<'a>(pairs: &'a Pairs, json_name: &str, proto_name: &str) -> Result<Option<&'a str>, ()> {
    let mut found = None;
    for (k, v) in pairs {
        if k == json_name || k == proto_name {
            if found.is_some() {
                return Err(());
            }
            found = Some(v.get());
        }
    }
    Ok(found)
}

fn text(raw: Option<&str>) -> Result<String, ()> {
    match raw {
        None | Some("null") => Ok(String::new()),
        Some(v) => serde_json::from_str::<String>(v).map_err(|_| ()),
    }
}

fn int64(raw: Option<&str>) -> Result<i64, ()> {
    let decoded;
    let number = match raw {
        None | Some("null") => return Ok(0),
        Some(v) if v.starts_with('"') => {
            decoded = serde_json::from_str::<String>(v).map_err(|_| ())?;
            decoded.as_str()
        }
        Some(v) => v,
    };
    // Keep the original decimal digits. A float can round a fraction into
    // an integer or change a recording size above 2^53.
    let (mantissa, exponent) = match number.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().map_err(|_| ())?),
        None => (number, 0),
    };
    let (whole, fraction) = match mantissa.split_once('.') {
        Some((_, "")) => return Err(()),
        Some(parts) => parts,
        None => (mantissa, ""),
    };
    let integer = whole.strip_prefix('-').unwrap_or(whole);
    if integer.is_empty()
        || !integer.bytes().all(|b| b.is_ascii_digit())
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(());
    }
    let digits = format!("{whole}{fraction}");
    let significant = digits.trim_end_matches('0');
    if significant.is_empty() || significant == "-" {
        return Ok(0);
    }
    let zeros = i64::from(exponent) + whole.len() as i64 - significant.len() as i64;
    let factor = 10_i64
        .checked_pow(u32::try_from(zeros).map_err(|_| ())?)
        .ok_or(())?;
    let coefficient = significant.parse::<i64>().map_err(|_| ())?;
    coefficient.checked_mul(factor).ok_or(())
}

/// Go's `ReceiveWebhookEvent` decode step for the fields the receiver uses.
/// A body protojson would refuse (bad JSON, wrong types, duplicates) is an
/// error, which Go reports as an invalid signature.
pub fn parse_webhook(body: &[u8]) -> Result<WebhookEvent, LiveKitError> {
    let text_body = std::str::from_utf8(body).map_err(|_| LiveKitError)?;
    let root = object(text_body)?.ok_or(LiveKitError)?;
    let event = text(field(&root, "event", "event")?)?;
    let room = match field(&root, "room", "room")? {
        Some(raw) => match object(raw)? {
            Some(pairs) => text(field(&pairs, "name", "name")?)?,
            None => String::new(),
        },
        None => String::new(),
    };
    let participant = match field(&root, "participant", "participant")? {
        Some(raw) => object(raw)?
            .map(|pairs| text(field(&pairs, "identity", "identity")?))
            .transpose()?,
        None => None,
    };
    let egress = match field(&root, "egressInfo", "egress_info")? {
        Some(raw) => object(raw)?.map(|p| egress_info(&p)).transpose()?,
        None => None,
    };
    Ok(WebhookEvent {
        event,
        room,
        participant,
        egress,
    })
}

const STATUS: [&str; 7] = [
    "EGRESS_STARTING",
    "EGRESS_ACTIVE",
    "EGRESS_ENDING",
    "EGRESS_COMPLETE",
    "EGRESS_FAILED",
    "EGRESS_ABORTED",
    "EGRESS_LIMIT_REACHED",
];

fn egress_id(item: &Value) -> Result<&str, ()> {
    if item.get("egress_id").is_some() {
        // A snake_case alias alongside the canonical key is ambiguous.
        return Err(());
    }
    identifier(item.get("egressId").ok_or(())?)
}

fn egress_entry(item: &Value) -> Result<(String, bool, i64), ()> {
    if item.get("code").is_some() {
        return Err(());
    }
    let id = egress_id(item)?;
    match (item.get("roomName"), item.get("room_name")) {
        (Some(_), Some(_)) => return Err(()),
        (Some(name), None) | (None, Some(name)) => {
            identifier(name)?;
        }
        (None, None) => {}
    }
    let status = match item.get("status") {
        None => 0, // ProtoJSON omits EGRESS_STARTING.
        Some(Value::String(name)) => STATUS.iter().position(|s| *s == name).ok_or(())?,
        Some(value) => usize::try_from(value.as_u64().ok_or(())?).map_err(|_| ())?,
    };
    if status >= STATUS.len() {
        return Err(());
    }
    let timestamp = |key: &str, alias: &str| match (item.get(key), item.get(alias)) {
        (Some(_), Some(_)) => Err(()),
        (None, None) => Ok(0),
        (Some(value), None) | (None, Some(value)) => match value {
            Value::String(s) => s.parse::<i64>().map_err(|_| ()),
            _ => value.as_i64().ok_or(()),
        },
    };
    let started = timestamp("startedAt", "started_at")?;
    let updated = timestamp("updatedAt", "updated_at")?;
    if started < 0 || updated < 0 {
        return Err(());
    }
    let start = if started == 0 { updated } else { started };
    Ok((id.to_owned(), status <= 2, start))
}

fn egress_info(pairs: &Pairs) -> Result<EgressInfo, ()> {
    let egress_id = text(field(pairs, "egressId", "egress_id")?)?;
    let room_name = text(field(pairs, "roomName", "room_name")?)?;
    let error = text(field(pairs, "error", "error")?)?;
    // Enum: name or number; the default (STARTING) is omitted by protojson.
    let status = match field(pairs, "status", "status")? {
        None | Some("null") => None,
        Some(raw) => match serde_json::from_str::<Value>(raw).map_err(|_| ())? {
            Value::String(name) => match STATUS.iter().position(|s| *s == name) {
                Some(0) => None,
                Some(n) => Some(json!(STATUS[n])),
                None => return Err(()),
            },
            Value::Number(n) => {
                let n = n.as_i64().filter(|n| i32::try_from(*n).is_ok()).ok_or(())?;
                match n {
                    0 => None,
                    1..=6 => Some(json!(STATUS[n as usize])),
                    other => Some(json!(other)),
                }
            }
            _ => return Err(()),
        },
    };
    let mut results = Vec::new();
    match field(pairs, "fileResults", "file_results")? {
        None | Some("null") => {}
        Some(raw) => {
            let items: Vec<Box<serde_json::value::RawValue>> =
                serde_json::from_str(raw).map_err(|_| ())?;
            for item in items {
                let file = object(item.get())?.ok_or(())?;
                let mut entry = serde_json::Map::new();
                for (name, key) in [("size", "size"), ("duration", "duration")] {
                    let n = int64(field(&file, name, key)?)?;
                    if n != 0 {
                        entry.insert(name.into(), json!(n.to_string()));
                    }
                }
                results.push(Value::Object(entry));
            }
        }
    }
    let mut info = serde_json::Map::new();
    if !egress_id.is_empty() {
        info.insert("egressId".into(), json!(egress_id));
    }
    if !room_name.is_empty() {
        info.insert("roomName".into(), json!(room_name));
    }
    if let Some(status) = status {
        info.insert("status".into(), status);
    }
    if !error.is_empty() {
        info.insert("error".into(), json!(error));
    }
    if !results.is_empty() {
        info.insert("fileResults".into(), Value::Array(results));
    }
    Ok(EgressInfo {
        egress_id,
        room_name,
        info_json: Value::Object(info).to_string(),
    })
}

pub use setjoin_contracts::ids::parse_uuid;

// Identifiers must match subsequent lookups exactly. Never normalize a bad
// identifier into a different room, participant or recording.
fn identifier(value: &Value) -> Result<&str, ()> {
    value
        .as_str()
        .filter(|id| !id.is_empty() && id.trim() == *id && !id.chars().any(char::is_control))
        .ok_or(())
}

// LiveKit can omit the sole repeated field in an empty ProtoJSON response.
// A different envelope or one malformed entry invalidates the entire snapshot.
fn proto_list<'a>(v: &'a Value, list: &str) -> Result<&'a [Value], ()> {
    let root = v.as_object().ok_or(())?;
    match root.get(list) {
        Some(Value::Array(items)) if root.len() == 1 => Ok(items),
        None if root.is_empty() => Ok(&[]),
        _ => Err(()),
    }
}

fn names(v: &Value, list: &str, field: &str) -> Result<Vec<String>, ()> {
    let ids = proto_list(v, list)?
        .iter()
        .map(|item| identifier(item.get(field).ok_or(())?).map(str::to_owned))
        .collect::<Result<Vec<_>, _>>()?;
    unique(ids, String::as_str)
}

fn unique<T>(rows: Vec<T>, key: impl Fn(&T) -> &str) -> Result<Vec<T>, ()> {
    let mut seen = std::collections::HashSet::new();
    if rows.iter().any(|row| !seen.insert(key(row))) {
        return Err(());
    }
    Ok(rows)
}

fn caption_rooms(bytes: &[u8]) -> Result<Vec<String>, ()> {
    // ASR always sends an explicit rooms array, including when idle.
    let v: Value = setjoin_http_wire::input::parse_json(bytes).map_err(|_| ())?;
    let ids = v
        .as_object()
        .filter(|root| root.len() == 1)
        .and_then(|root| root.get("rooms"))
        .and_then(Value::as_array)
        .ok_or(())?
        .iter()
        .map(|room| identifier(room).map(str::to_owned))
        .collect::<Result<Vec<_>, _>>()?;
    unique(ids, String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breakout_token_is_bound_to_the_child_and_authenticated_participant() {
        let key = format!(
            "{:x}",
            u128::from_be_bytes(crate::http::random_16().unwrap())
        );
        let livekit = LiveKit::new("test", &key, "", false, false);
        let mut spec = GrantSpec {
            room: "00000000-0000-4000-8000-000000000002".into(),
            identity: "u:42".into(),
            ..GrantSpec::default()
        };
        for (requested, expected) in [(900, 60), (12, 12)] {
            spec.ttl_seconds = requested;
            let (token, expires) = livekit.mint(&spec).unwrap();
            let payload = URL_SAFE_NO_PAD
                .decode(token.split('.').nth(1).unwrap())
                .unwrap();
            let claims: Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(claims["sub"], "u:42");
            assert_eq!(claims["identity"], "u:42");
            assert_eq!(
                expires.parse::<jiff::Timestamp>().unwrap(),
                jiff::Timestamp::from_second(claims["exp"].as_i64().unwrap()).unwrap()
            );
            assert_eq!(claims["video"]["room"], spec.room);
            assert_eq!(claims["video"]["roomJoin"], true);
            assert!(claims["video"].get("roomAdmin").is_none());
            assert_eq!(
                claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
                expected
            );
        }
        spec.identity.clear();
        assert!(livekit.mint(&spec).is_err());
        spec.identity = "u:42".into();
        spec.room.clear();
        assert!(livekit.mint(&spec).is_err());
    }

    async fn twirp_responses(
        path: &'static str,
        replies: impl Iterator<Item = &'static str> + Send + 'static,
    ) -> (LiveKit, tokio::task::JoinHandle<()>) {
        use http_body_util::{BodyExt, Full};
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::{convert::Infallible, net::Ipv4Addr};

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let peer = tokio::spawn(async move {
            for body in replies {
                let (socket, _) = listener.accept().await.unwrap();
                let service = service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| async move {
                        assert_eq!(req.uri().path(), path);
                        req.into_body().collect().await.unwrap();
                        Ok::<_, Infallible>(hyper::Response::new(Full::new(
                            bytes::Bytes::from_static(body.as_bytes()),
                        )))
                    },
                );
                hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(socket), service)
                    .await
                    .unwrap();
            }
        });
        (LiveKit::new("k", "s", &url, true, false), peer)
    }

    #[tokio::test]
    async fn sidecar_cap_applies_to_decoded_streams_and_rejects_ranged_success() {
        use flate2::{write::GzEncoder, Compression};
        use http_body_util::{BodyExt, Full};
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::{convert::Infallible, io::Write, net::Ipv4Addr};

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let peer = tokio::spawn(async move {
            for (json, size, ranged) in [
                ("{}", MAX_SIDECAR_BODY + 1, false),
                (r#"{"rooms":[]}"#, MAX_SIDECAR_BODY + 1, false),
                ("{}", 2, true),
                ("{}", MAX_SIDECAR_BODY, false),
            ] {
                let (socket, _) = listener.accept().await.unwrap();
                let service = service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| async move {
                        req.into_body().collect().await.unwrap();
                        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
                        encoder.write_all(json.as_bytes()).unwrap();
                        encoder.write_all(&vec![b' '; size - json.len()]).unwrap();
                        let mut reply =
                            hyper::Response::builder().header("content-encoding", "gzip");
                        if ranged {
                            reply = reply.header("content-range", "bytes 0-1/100");
                        }
                        Ok::<_, Infallible>(
                            reply
                                .body(Full::new(bytes::Bytes::from(encoder.finish().unwrap())))
                                .unwrap(),
                        )
                    },
                );
                hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(socket), service)
                    .await
                    .unwrap();
            }
        });
        let client = LiveKit::new("k", "s", &url, false, true).with_asr(&url, "");
        assert!(client.list_rooms().await.is_err());
        assert!(client.captions_status().await.is_err());
        assert!(client.list_rooms().await.is_err());
        assert_eq!(client.list_rooms().await, Ok(vec![]));
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn create_room_rejects_malformed_or_mismatched_replies() {
        let invalid = [
            "",
            "{",
            "null",
            "[]",
            "{}{}",
            r#"{"code":"unavailable"}"#,
            r#"{"name":"main","code":"unavailable"}"#,
            r#"{"sid":"RM_main"}"#,
            r#"{"name":42}"#,
            r#"{"name":"other"}"#,
            r#"{"name":"other","name":"main"}"#,
        ];
        let valid = ["{}", r#"{"name":"main","sid":"RM_main"}"#];
        let (client, peer) = twirp_responses(
            "/twirp/livekit.RoomService/CreateRoom",
            invalid.into_iter().chain(valid),
        )
        .await;
        for body in invalid {
            assert!(client.create_room("main", 300, 20).await.is_err(), "{body}");
        }
        for body in valid {
            assert!(client.create_room("main", 300, 20).await.is_ok(), "{body}");
        }
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn eviction_requires_an_empty_protojson_acknowledgement() {
        let invalid = ["", "{", "null", "[]", "{}{}", r#"{"code":"unavailable"}"#];
        for (path, participant) in [
            ("/twirp/livekit.RoomService/RemoveParticipant", true),
            ("/twirp/livekit.RoomService/DeleteRoom", false),
        ] {
            let replies = invalid.into_iter().chain(["{}"]);
            let (client, peer) = twirp_responses(path, replies.clone()).await;
            for body in replies {
                let result = if participant {
                    client.remove_participant("main", "u:42").await
                } else {
                    client.delete_room("main").await
                };
                assert_eq!(result.is_ok(), body == "{}", "{path} {body:?}");
            }
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn recording_stop_rejects_malformed_or_mismatched_replies() {
        let invalid = [
            "",
            "{",
            "null",
            "[]",
            r#"{"code":"unavailable"}"#,
            r#"{"egressId":"EG_live","code":"unavailable"}"#,
            r#"{"egressId":"EG_other"}"#,
            r#"{"egressId":"EG_other","egressId":"EG_live"}"#,
            r#"{"egressId":"EG_live","egress_id":"EG_other"}"#,
            r#"{"egressId":"EG_live","status":"UNKNOWN"}"#,
        ];
        let valid = ["{}", r#"{"egressId":"EG_live","status":"EGRESS_ENDING"}"#];
        let (client, peer) = twirp_responses(
            "/twirp/livekit.Egress/StopEgress",
            invalid.into_iter().chain(valid),
        )
        .await;
        for body in invalid {
            assert!(client.stop_egress("EG_live").await.is_err(), "{body}");
        }
        for body in valid {
            assert!(client.stop_egress("EG_live").await.is_ok(), "{body}");
        }
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn recording_start_requires_a_usable_egress_id() {
        let invalid = [
            "{}",
            r#"{"egressId":null}"#,
            r#"{"egressId":42}"#,
            r#"{"egressId":""}"#,
            r#"{"egressId":" \t"}"#,
            r#"{"egressId":" EG_live"}"#,
            r#"{"egressId":"EG_one","egressId":"EG_two"}"#,
            r#"{"egressId":"EG_one","egress_id":"EG_two"}"#,
            r#"{"egressId":"EG_one","error":"failed"}"#,
            r#"{"egressId":"EG_one","code":"unavailable"}"#,
            r#"{"egressId":"EG_one","status":"EGRESS_FAILED"}"#,
            r#"{"egressId":"EG_one","status":"EGRESS_ENDING"}"#,
            r#"{"egressId":"EG_one","roomName":"other"}"#,
            r#"{"egressId":"EG_one","room_name":"other"}"#,
            r#"{"egressId":"EG_one","roomName":"main","room_name":"other"}"#,
            r#"{"egressId":"EG_one","roomName":"main","room_name":"main"}"#,
        ];
        let valid = [
            r#"{"egressId":"EG_live"}"#,
            r#"{"egressId":"EG_live","room_name":"main"}"#,
        ];
        let (client, peer) = twirp_responses(
            "/twirp/livekit.Egress/StartRoomCompositeEgress",
            invalid.into_iter().chain(valid),
        )
        .await;
        let client = client.with_s3(EgressS3::from_values("localhost:9000", false, "", "", ""));
        for body in invalid {
            assert_eq!(
                client.start_room_composite("main", "file.mp4").await,
                Err(PeripheralError::Failed),
                "{body}"
            );
        }
        for body in valid {
            assert_eq!(
                client.start_room_composite("main", "file.mp4").await,
                Ok("EG_live".into()),
                "{body}"
            );
        }
        peer.await.unwrap();
    }

    #[test]
    fn livekit_lists_distinguish_empty_from_incomplete_snapshots() {
        for (list, field) in [("rooms", "name"), ("participants", "identity")] {
            let read = |v: Value| names(&v, list, field);
            assert_eq!(read(json!({})), Ok(vec![]));
            assert_eq!(read(json!({(list): []})), Ok(vec![]));
            assert!(read(json!({(list): [], "error": "partial"})).is_err());
            let valid = json!({(field): "main"});
            assert_eq!(read(json!({(list): [valid]})), Ok(vec!["main".into()]));
            assert!(read(json!({(list): [valid, valid]})).is_err());
            for bad in [json!(null), json!([]), json!({"error": "unavailable"})] {
                assert!(read(bad).is_err());
            }
            for bad in [json!(null), json!({}), json!("main")] {
                assert!(read(json!({(list): bad})).is_err());
                assert!(read(json!({(list): [valid, bad]})).is_err());
            }
            for id in [json!(null), json!(7), json!(""), json!(" "), json!(" main")] {
                assert!(read(json!({(list): [valid, {(field): id}]})).is_err());
            }
        }
    }

    #[test]
    fn captions_require_an_explicit_complete_room_list() {
        for bad in [
            "{}",
            "null",
            r#"{"rooms":null}"#,
            r#"{"rooms":{}}"#,
            r#"{"rooms":[],"error":"partial"}"#,
            r#"{"rooms":["main",null]}"#,
            r#"{"rooms":["main","main"]}"#,
            r#"{"rooms":["main",42]}"#,
            r#"{"rooms":["main",""]}"#,
            r#"{"rooms":["main"," \t"]}"#,
            r#"{"rooms":["main"],"rooms":[]}"#,
        ] {
            assert!(caption_rooms(bad.as_bytes()).is_err(), "{bad}");
        }
        assert_eq!(caption_rooms(br#"{"rooms":[]}"#), Ok(vec![]));
        assert_eq!(
            caption_rooms(br#"{"rooms":["main","child"]}"#),
            Ok(vec!["main".into(), "child".into()])
        );
    }

    #[tokio::test]
    async fn list_egress_rejects_incomplete_snapshots_and_accepts_the_next_lookup() {
        let invalid = [
            r#"{"items":[{"egressId":"EG_live""#,
            "null",
            "[]",
            r#"{"error":"unavailable"}"#,
            r#"{"items":null}"#,
            r#"{"items":{}}"#,
            r#"{"items":[{"egressId":"EG_live"}],"items":[]}"#,
            r#"{"items":[{"egressId":"EG_other"},{}]}"#,
            r#"{"items":[{"egressId":"EG_live"},{"egressId":"EG_other","code":"unavailable"}]}"#,
            r#"{"items":[{"egressId":"EG_live"},{"egressId":"EG_live","status":3}]}"#,
            r#"{"items":[{"egressId":" "}]}"#,
            r#"{"items":[{"egressId":"EG_live","status":"UNKNOWN"}]}"#,
            r#"{"items":[{"egressId":"EG_live","status":99}]}"#,
            r#"{"items":[{"egressId":"EG_live","roomName":" main"}]}"#,
            r#"{"items":[{"egressId":"EG_live","room_name":42}]}"#,
            r#"{"items":[{"egressId":"EG_live","roomName":"main","room_name":"main"}]}"#,
            r#"{"items":[{"egressId":"EG_live","startedAt":"bad"}]}"#,
            r#"{"items":[{"egressId":"EG_live","startedAt":"1","started_at":"2"}]}"#,
            r#"{"items":[{"egressId":"EG_live","updatedAt":1,"updated_at":1}]}"#,
            r#"{"items":[{"egressId":"EG_live","started_at":"bad"}]}"#,
        ];
        let valid = r#"{"items":[
            {"egressId":"EG_live","status":"EGRESS_ACTIVE","startedAt":"9007199254740993"},
            {"egressId":"EG_starting","updatedAt":42,"roomName":"main"},
            {"egressId":"EG_alias","started_at":"9007199254740993","updatedAt":42},
            {"egressId":"EG_pending","updated_at":"43","room_name":"main"},
            {"egressId":"EG_done","status":3}
        ]}"#;
        let (client, peer) = twirp_responses(
            "/twirp/livekit.Egress/ListEgress",
            invalid.into_iter().chain([valid, "{}", r#"{"items":[]}"#]),
        )
        .await;
        for body in invalid {
            assert!(client.list_egress().await.is_err(), "{body}");
        }
        assert_eq!(
            client.list_egress().await.unwrap(),
            [
                ("EG_live".to_owned(), true, 9_007_199_254_740_993),
                ("EG_starting".to_owned(), true, 42),
                ("EG_alias".to_owned(), true, 9_007_199_254_740_993),
                ("EG_pending".to_owned(), true, 43),
                ("EG_done".to_owned(), false, 0),
            ]
        );
        assert_eq!(client.list_egress().await, Ok(Vec::new()));
        assert_eq!(client.list_egress().await, Ok(Vec::new()));
        peer.await.unwrap();
    }

    #[test]
    fn egress_s3_does_not_double_prepend_scheme() {
        let http = EgressS3::from_values("http://localhost:9000", false, "a", "b", "c");
        assert_eq!(http.endpoint, "http://localhost:9000");

        let https = EgressS3::from_values("https://s3.example.com:9000", false, "a", "b", "c");
        assert_eq!(https.endpoint, "https://s3.example.com:9000");

        let upper = EgressS3::from_values("HTTP://[::1]:9000", true, "a", "b", "c");
        assert_eq!(upper.endpoint, "HTTP://[::1]:9000");

        let bare_insecure = EgressS3::from_values("localhost:9000", false, "a", "b", "c");
        assert_eq!(bare_insecure.endpoint, "http://localhost:9000");

        let bare_secure = EgressS3::from_values("s3.example.com:9000", true, "a", "b", "c");
        assert_eq!(bare_secure.endpoint, "https://s3.example.com:9000");
    }

    #[test]
    fn egress_s3_minio_secure_overrides_s3_secure() {
        let sink = |minio: &str, s3: &str| {
            EgressS3::from_lookup(|name| match name {
                "S3_ENDPOINT" => Some("s3.example:9000".into()),
                "MINIO_SECURE" => Some(minio.into()),
                "S3_SECURE" => Some(s3.into()),
                _ => None,
            })
        };
        assert_eq!(sink("true", "false").endpoint, "https://s3.example:9000");
        assert!(sink("false", "true").endpoint.is_empty());
        assert_eq!(sink("", "true").endpoint, "https://s3.example:9000");
        let local = EgressS3::from_lookup(|_| None);
        assert_eq!(
            local.endpoint,
            format!("http://{}:9000", std::net::Ipv4Addr::LOCALHOST)
        );
    }

    #[tokio::test]
    async fn egress_s3_rejects_remote_plaintext_before_recording_start() {
        let (client, peer) = twirp_responses(
            "/twirp/livekit.Egress/StartRoomCompositeEgress",
            std::iter::once(r#"{"egressId":"EG_live"}"#),
        )
        .await;
        for (endpoint, secure) in [
            ("s3.example:9000", false),
            ("http://s3.example:9000", true),
            ("HTTP://localhost.example:9000", false),
            ("http://localhost@s3.example", false),
            ("http://localhost:bad", false),
            ("ftp://localhost", true),
        ] {
            let sink = EgressS3::from_values(endpoint, secure, "a", "b", "c");
            assert!(sink.endpoint.is_empty(), "{endpoint}");
            assert!(sink.access_key.is_empty() && sink.secret_key.is_empty());
            let rejected = client.clone().with_s3(sink);
            assert_eq!(
                rejected.start_room_composite("main", "file.mp4").await,
                Err(PeripheralError::Failed)
            );
        }
        // Only the valid sink may consume the peer's single success response.
        let sink = EgressS3::from_values("https://s3.example", false, "a", "b", "c");
        let client = client.with_s3(sink);
        assert_eq!(
            client.start_room_composite("main", "file.mp4").await,
            Ok("EG_live".into())
        );
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn captions_ready_probes_readyz_status() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for code in ["200 OK", "500 Internal Server Error"] {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let resp =
                    format!("HTTP/1.1 {code}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let lk = LiveKit::unconfigured().with_asr(&format!("http://{addr}"), "asr-tok");
        assert!(lk.captions_ready().await.is_ok());
        assert!(lk.captions_ready().await.is_err());
        let _ = srv.await;
        assert!(lk.captions_ready().await.is_err());
    }

    #[test]
    fn webhook_requires_a_configured_issuer_and_numeric_time_claims_when_present() {
        let secret = format!(
            "{:x}",
            u128::from_be_bytes(crate::http::random_16().unwrap())
        );
        let client = LiveKit::new("test", &secret, "", false, false);
        let body = br#"{"event":"participant_left"}"#;
        let digest = STANDARD.encode(Sha256::digest(body));
        let mut claims = json!({"iss":"test","sha256":digest});
        let verify = |receiver: &LiveKit, claims: &Value| {
            let token = client.sign(claims).unwrap();
            receiver.verify_webhook(Some(&token), body)
        };
        assert!(verify(&client, &claims));
        claims["nbf"] = json!(0);
        claims["exp"] = json!(now() + 3600);
        assert!(verify(&client, &claims));
        for name in ["exp", "nbf"] {
            let mut invalid = claims.clone();
            invalid[name] = Value::Null;
            assert!(!verify(&client, &invalid), "{name}");
        }
        claims["iss"] = json!("");
        let missing_key = LiveKit::new("", &secret, "", false, false);
        assert!(!verify(&missing_key, &claims));
    }

    #[test]
    fn webhook_rejects_duplicate_signed_algorithm_or_expiration() {
        let key = crate::http::random_16().unwrap();
        let secret = URL_SAFE_NO_PAD.encode(key);
        let client = LiveKit::new("test", &secret, "", false, false);
        let body = br#"{"event":"participant_left"}"#;
        let digest = STANDARD.encode(Sha256::digest(body));
        let verify = |header: &str, extra: &str| {
            let exp = now() + 3600;
            let claims = format!(r#"{{"iss":"test","sha256":"{digest}",{extra}"exp":{exp}}}"#);
            let head = URL_SAFE_NO_PAD.encode(header);
            let payload = URL_SAFE_NO_PAD.encode(claims);
            let input = format!("{head}.{payload}");
            let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
            mac.update(input.as_bytes());
            let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
            client.verify_webhook(Some(&format!("{input}.{signature}")), body)
        };
        let header = r#"{"alg":"HS256"}"#;
        assert!(verify(header, ""));
        assert!(!verify(header, r#""exp":0,"#));
        assert!(!verify(r#"{"alg":"none","alg":"HS256"}"#, ""));
    }

    #[test]
    fn webhook_requires_an_object_with_only_json_whitespace_around_it() {
        let event = r#"{"event":"participant_left","participant":{"identity":"u:19"}}"#;
        for body in [
            "null".to_owned(),
            format!("\u{a0}{event}"),
            format!("{event}\u{b}"),
        ] {
            assert!(parse_webhook(body.as_bytes()).is_err());
        }
        let valid = format!(" \t{event}\r\n");
        let parsed = parse_webhook(valid.as_bytes()).unwrap();
        assert_eq!(parsed.participant.as_deref(), Some("u:19"));
    }

    #[test]
    fn webhook_preserves_recording_sizes_and_omits_default_fields() {
        let event = parse_webhook(
            br#"{
            "event":"egress_ended","room":null,"participant":null,
            "egress_info":{"egress_id":"record-a","roomName":"main","status":3,
                "file_results":[{"size":"9007199254740993","duration":2.5e3},
                                {"size":null,"duration":"5e2"},{}]}
        }"#,
        )
        .unwrap();
        assert_eq!(event.event, "egress_ended");
        assert!(event.room.is_empty());
        assert!(event.participant.is_none());
        let info = event.egress.expect("recording metadata");
        assert_eq!(info.egress_id, "record-a");
        assert_eq!(info.room_name, "main");
        assert_eq!(
            serde_json::from_str::<Value>(&info.info_json).unwrap(),
            json!({
                "egressId":"record-a","roomName":"main","status":"EGRESS_COMPLETE",
                "fileResults":[{"size":"9007199254740993","duration":"2500"},{"duration":"500"},{}]
            })
        );
    }

    #[test]
    fn webhook_decodes_recording_numbers_without_float_rounding() {
        let event = parse_webhook(
            br#"{"egressInfo":{"fileResults":[
                {"size":9007199254740993.0,"duration":"9.223372036854775807e18"},
                {"size":"90071992547409930e-1","duration":2.50e3}
            ]}}"#,
        )
        .unwrap();
        let info = event.egress.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&info.info_json).unwrap()["fileResults"],
            json!([
                {"size":"9007199254740993","duration":"9223372036854775807"},
                {"size":"9007199254740993","duration":"2500"}
            ])
        );
    }

    #[test]
    fn webhook_handles_named_and_numeric_recording_states() {
        for (status, expected) in [
            (json!(0), json!({})),
            (json!(null), json!({})),
            (json!("EGRESS_STARTING"), json!({})),
            (json!("EGRESS_FAILED"), json!({"status":"EGRESS_FAILED"})),
            (json!(99), json!({"status":99})),
        ] {
            let bytes = serde_json::to_vec(&json!({"egressInfo":{"status":status}})).unwrap();
            let info = parse_webhook(&bytes).unwrap().egress.unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&info.info_json).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn ambiguous_or_lossy_recording_fields_fail_the_entire_event() {
        for payload in [
            r#"{"egressInfo":{},"egress_info":{}}"#,
            r#"{"egressInfo":{"roomName":"a","room_name":"b"}}"#,
            r#"{"egressInfo":{"status":"STARTING"}}"#,
            r#"{"egressInfo":{"status":true}}"#,
            r#"{"egressInfo":{"status":2147483648}}"#,
            r#"{"egressInfo":{"fileResults":[{"size":1},{"duration":0.125}]}}"#,
            r#"{"egressInfo":{"fileResults":[{"size":"9223372036854775808"}]}}"#,
            r#"{"egressInfo":{"fileResults":[{"size":"-9223372036854775809"}]}}"#,
            r#"{"egressInfo":{"fileResults":[{"duration":9007199254740992.5}]}}"#,
            r#"{"egressInfo":{"fileResults":[{"duration":"1e-400"}]}}"#,
            r#"{"egressInfo":{"fileResults":[{"size":false}]}}"#,
            r#"{"egressInfo":{"fileResults":[null]}}"#,
        ] {
            assert!(parse_webhook(payload.as_bytes()).is_err(), "{payload}");
        }
    }
}
