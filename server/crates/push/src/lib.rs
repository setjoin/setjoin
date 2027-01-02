//! Shared push transports, ported on demand for the standalone operator CLI.
#![forbid(unsafe_code)]
mod apns;
pub mod eas_ping;
pub mod exchange_wakeup;
mod webpush;
use base64::{
    alphabet::URL_SAFE,
    engine::{general_purpose::GeneralPurpose, GeneralPurposeConfig},
    Engine,
};

pub struct Status {
    pub provider: &'static str,
    pub state: &'static str,
    pub detail: String,
}
fn env(key: &str) -> String {
    std::env::var(key).unwrap_or_default()
}
fn status(provider: &'static str, state: &'static str, detail: String) -> Status {
    Status {
        provider,
        state,
        detail,
    }
}
fn io_error(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "no such file or directory".into(),
        std::io::ErrorKind::PermissionDenied => "permission denied".into(),
        _ => e.to_string(),
    }
}
pub fn raw_url_decode(value: &str) -> Result<Vec<u8>, String> {
    let clean = value.replace(['\r', '\n'], "");
    let config = GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true);
    GeneralPurpose::new(&URL_SAFE, config)
        .decode(&clean)
        .map_err(|e| {
            let index = match e {
                base64::DecodeError::InvalidByte(i, _)
                | base64::DecodeError::InvalidLastSymbol(i, _) => i,
                base64::DecodeError::InvalidLength(n) => n.saturating_sub(1),
                _ => clean.find('=').unwrap_or(0),
            };
            format!("illegal base64 data at input byte {index}")
        })
}
enum Provider {
    Webpush {
        private: Vec<u8>,
        subject: String,
    },
    Apns {
        identity: Vec<u8>,
        client: Option<reqwest::Client>,
        bundle: String,
        production: bool,
    },
    Fcm {
        sa: serde_json::Value,
        token: Option<Token>,
    },
    Hms {
        app: String,
        secret: String,
    },
}
struct Token {
    value: String,
    expires: Option<u64>,
}
impl Token {
    fn reusable(&self, at: u64) -> bool {
        self.expires
            .is_some_and(|expiry| expiry > at.saturating_add(10))
    }
}
pub struct Set {
    providers: std::collections::BTreeMap<&'static str, Provider>,
}
impl Set {
    pub fn any(&self) -> bool {
        !self.providers.is_empty()
    }
    pub async fn send(
        &mut self,
        kind: &str,
        device: &str,
        payload: &[u8],
    ) -> Option<Result<(), String>> {
        let provider = self.providers.get_mut(kind)?;
        Some(match provider {
            Provider::Hms { app, secret } => hms_send(app, secret, device, payload).await,
            Provider::Fcm { sa, token } => fcm_send(sa, token, device, payload).await,
            Provider::Apns {
                identity,
                client,
                bundle,
                production,
            } => apns::send(identity, client, bundle, *production, device, payload).await,
            Provider::Webpush { private, subject } => {
                webpush::send(private, subject, device, payload).await
            }
        })
    }
}
pub fn build() -> (Set, Vec<Status>) {
    let mut set = Set {
        providers: std::collections::BTreeMap::new(),
    };
    let mut statuses = ["webpush", "apns", "fcm", "hms"]
        .into_iter()
        .map(|kind| status(kind, "absent", String::new()))
        .collect::<Vec<_>>();
    let vapid = env("VAPID_PRIVATE_KEY");
    if !vapid.is_empty() {
        statuses[0] = match raw_url_decode(&vapid) {
            Err(e) => status(
                "webpush",
                "invalid",
                format!("VAPID_PRIVATE_KEY is not valid base64url: {e}"),
            ),
            Ok(raw) if raw.len() != 32 => status(
                "webpush",
                "invalid",
                format!(
                    "VAPID_PRIVATE_KEY must decode to the 32-byte P-256 private scalar; got {} bytes",
                    raw.len()
                ),
            ),
            Ok(raw) if p256::SecretKey::from_slice(&raw).is_err() => status(
                "webpush",
                "invalid",
                "VAPID_PRIVATE_KEY is not a valid P-256 private scalar".into(),
            ),
            Ok(private) => {
                let configured = env("VAPID_SUBJECT");
                let contact = if configured.is_empty() {
                    "mailto:admin@localhost"
                } else {
                    &configured
                };
                match webpush::vapid_subject(contact) {
                    Some(subject) => {
                        set.providers
                            .insert("webpush", Provider::Webpush { private, subject });
                        status("webpush", "configured", format!("VAPID subject {contact}"))
                    }
                    None => status(
                        "webpush",
                        "invalid",
                        "VAPID_SUBJECT must be an email address, mailto URI or HTTPS URL".into(),
                    ),
                }
            }
        };
    }
    let production = production();
    let path = env("APNS_CERT_PATH");
    if !path.is_empty() {
        statuses[1] = match apns::identity(&path, &env("APNS_CERT_PASSWORD")) {
            Err(e) => status("apns", "invalid", e),
            Ok(identity) => {
                let bundle = env("APNS_BUNDLE_ID");
                let detail = format!("bundle {bundle}");
                set.providers.insert(
                    "apns",
                    Provider::Apns {
                        identity,
                        client: None,
                        bundle,
                        production,
                    },
                );
                status("apns", "configured", detail)
            }
        };
    }
    let path = env("FCM_SERVICE_ACCOUNT_FILE");
    if !path.is_empty() {
        statuses[2] = match fcm_config(&path) {
            Err(e) => status("fcm", "invalid", e),
            Ok(sa) => {
                let detail = format!("project {}", sa["project_id"].as_str().unwrap_or_default());
                set.providers
                    .insert("fcm", Provider::Fcm { sa, token: None });
                status("fcm", "configured", detail)
            }
        };
    }
    let app = env("HMS_APP_ID");
    if !app.is_empty() {
        let detail = format!("app {app}");
        set.providers.insert(
            "hms",
            Provider::Hms {
                app,
                secret: env("HMS_APP_SECRET"),
            },
        );
        statuses[3] = status("hms", "configured", detail);
    }
    (set, statuses)
}
fn production() -> bool {
    let raw = env("APNS_PRODUCTION");
    match raw.as_str() {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => true,
        "" | "0" | "f" | "F" | "FALSE" | "false" | "False" => false,
        _ => {
            let displayed = if raw
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '=' | '"'))
            {
                format!("{raw:?}")
            } else {
                raw
            };
            eprintln!(
                "{} WARN envutil: invalid boolean value; substituting false raw={displayed}",
                jiff::Zoned::now().strftime("%Y/%m/%d %H:%M:%S")
            );
            false
        }
    }
}
fn fcm_config(path: &str) -> Result<serde_json::Value, String> {
    let bytes =
        std::fs::read(path).map_err(|e| format!("read SA file: open {path}: {}", io_error(&e)))?;
    let sa: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
        format!(
            "fcm service account: {}",
            if e.is_eof() {
                "unexpected end of JSON input".to_owned()
            } else {
                e.to_string()
            }
        )
    })?;
    let kind = sa["type"].as_str().unwrap_or_default();
    if kind != "service_account" {
        return Err(format!("fcm service account: google: read JWT from JSON credentials: 'type' field is {kind:?} (expected \"service_account\")"));
    }
    if sa["project_id"].as_str().unwrap_or_default().is_empty() {
        return Err("fcm service account: missing project_id".into());
    }
    Ok(sa)
}
pub async fn doctor() -> Vec<Status> {
    let (mut set, mut statuses) = build();
    for status in &mut statuses {
        let outcome = match set.providers.get_mut(status.provider) {
            Some(Provider::Fcm { sa, .. }) => Some(fcm_oauth(sa).await.map(|_| ())),
            Some(Provider::Hms { app, secret }) => Some(hms_oauth(app, secret).await.map(|_| ())),
            _ => None,
        };
        if let Some(Err(e)) = outcome {
            status.state = "invalid";
            status.detail = format!("OAuth failed: {e}");
        }
    }
    statuses
}
const HMS_DATA_BYTES: usize = 4096;
// FCM counts both keys and values in the data map for a single device.
const FCM_DATA_VALUE_BYTES: usize = 4096 - "data".len();

fn hex(payload: &[u8], max_bytes: usize) -> Option<String> {
    if payload.len() > max_bytes / 2 {
        return None;
    }
    Some(payload.iter().map(|b| format!("{b:02x}")).collect())
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
// A 307 or 308 can replay the entire OAuth or notification body at another URL.
fn provider_client() -> Result<reqwest::Client, reqwest::Error> {
    setjoin_tls::install_default_provider();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()
}

const PROVIDER_BODY_LIMIT: usize = 64 * 1024;

fn append_provider_chunk(body: &mut Vec<u8>, chunk: &[u8]) -> Result<(), &'static str> {
    if chunk.len() > PROVIDER_BODY_LIMIT.saturating_sub(body.len()) {
        return Err("response too large");
    }
    body.extend_from_slice(chunk);
    Ok(())
}

async fn provider_body(mut response: reqwest::Response) -> Result<Vec<u8>, &'static str> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "unreadable response")? {
        append_provider_chunk(&mut body, &chunk)?;
    }
    Ok(body)
}

async fn hms_send(app: &str, secret: &str, device: &str, payload: &[u8]) -> Result<(), String> {
    let data = hex(payload, HMS_DATA_BYTES).ok_or("hms: payload too large")?;
    let token = hms_oauth(app, secret).await.map_err(|e| scrub(&e))?;
    let body =
        serde_json::json!({"message":{"token":[device],"data":data,"android":{"urgency":"HIGH"}}});
    let endpoint = format!("https://push-api.cloud.huawei.com/v3/{app}/messages:send");
    let client = provider_client().map_err(|e| format!("hms send: {}", e.without_url()))?;
    let response = client
        .post(&endpoint)
        .bearer_auth(token)
        .header("Content-Type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| format!("hms send: {}", scrub(&e.to_string())))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(format!("hms: HTTP {status}"));
    }
    let bytes = provider_body(response)
        .await
        .map_err(|e| format!("hms: {e}"))?;
    hms_result(&bytes)
}
fn hms_result(bytes: &[u8]) -> Result<(), String> {
    let result: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| "hms: invalid response")?;
    let code = result["code"]
        .as_str()
        .filter(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or("hms: invalid response")?;
    if matches!(code, "80300007" | "80100000") {
        return Err(format!(
            "hms rejected {code}: push: device token no longer registered"
        ));
    }
    if code != "80000000" {
        return Err(format!("hms rejected: {code}"));
    }
    Ok(())
}
async fn fcm_send(
    sa: &serde_json::Value,
    token: &mut Option<Token>,
    device: &str,
    payload: &[u8],
) -> Result<(), String> {
    let data = hex(payload, FCM_DATA_VALUE_BYTES).ok_or("fcm: payload too large")?;
    if token.as_ref().is_none_or(|t| !t.reusable(now())) {
        *token = Some(
            fcm_oauth(sa)
                .await
                .map_err(|e| format!("fcm token: {}", scrub(&e)))?,
        );
    }
    let body = serde_json::json!({"message":{"token":device,"data":{"data":data},"android":{"priority":"high"}}});
    let endpoint = format!(
        "https://fcm.googleapis.com/v1/projects/{}/messages:send",
        sa["project_id"].as_str().unwrap_or_default()
    );
    let response = provider_client()
        .map_err(|e| format!("fcm send: {}", e.without_url()))?
        .post(endpoint)
        .bearer_auth(&token.as_ref().ok_or("fcm: missing token")?.value)
        .header("Content-Type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| format!("fcm send: {}", scrub(&e.to_string())))?;
    let status = response.status().as_u16();
    let error = if status == 404 {
        provider_body(response).await.ok()
    } else {
        None
    };
    fcm_result(token, status, error.as_deref().unwrap_or_default())
}
fn fcm_result(token: &mut Option<Token>, status: u16, body: &[u8]) -> Result<(), String> {
    if status == 401 {
        // Refresh on the next send. Do not replay this notification here.
        *token = None;
    }
    if status == 404 {
        // A missing project also returns 404. Only FCM can retire a device.
        let response: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
        let details = response["error"]["details"].as_array();
        if details.is_some_and(|items| {
            items.iter().any(|detail| {
                detail["@type"] == "type.googleapis.com/google.firebase.fcm.v1.FcmError"
                    && detail["errorCode"] == "UNREGISTERED"
            })
        }) {
            return Err("fcm: HTTP 404: push: device token no longer registered".into());
        }
    }
    if status != 200 {
        return Err(format!("fcm: HTTP {status}"));
    }
    Ok(())
}
// Every provider transport error removes URL capabilities before reaching CLI,
// workers or database error sinks.
fn scrub(input: &str) -> String {
    let mut result = input.to_owned();
    let mut start = 0;
    loop {
        let tail = &result[start..];
        let lower = tail.to_ascii_lowercase();
        let next = [lower.find("https://"), lower.find("http://")]
            .into_iter()
            .flatten()
            .min();
        let Some(offset) = next else {
            break;
        };
        let offset = start + offset;
        let end = result[offset..]
            .find(|c: char| c.is_whitespace() || matches!(c, '\"' | '\'' | '<' | '>'))
            .map(|n| offset + n)
            .unwrap_or(result.len());
        let raw =
            result[offset..end].trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '}']);
        let replacement = url::Url::parse(raw)
            .ok()
            .filter(|u| u.host_str().is_some())
            .map(|u| {
                format!(
                    "{}://{}/[redacted]",
                    u.scheme(),
                    u[url::Position::BeforeHost..url::Position::AfterPort].to_owned()
                )
            })
            .unwrap_or_else(|| "[redacted]".into());
        let raw_end = offset + raw.len();
        result.replace_range(offset..raw_end, &replacement);
        start = offset + replacement.len();
    }
    result
}

fn bearer_token<'a>(
    value: &'a serde_json::Value,
    missing: &'static str,
) -> Result<&'a str, &'static str> {
    let token = value["access_token"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or(missing)?;
    if value.get("error").is_some() {
        return Err("oauth2: conflicting token and error response");
    }
    if let Some(kind) = value.get("token_type") {
        let kind = kind.as_str().unwrap_or_default();
        if !kind.eq_ignore_ascii_case("Bearer") {
            return Err("oauth2: invalid bearer token type");
        }
    }
    // RFC 6750 section 2.1 permits padding only after a nonempty token.
    let data = token.trim_end_matches('=');
    if data.is_empty()
        || !data.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
    {
        return Err("oauth2: invalid bearer token");
    }
    Ok(token)
}

async fn hms_oauth(app: &str, secret: &str) -> Result<String, String> {
    let client = provider_client().map_err(|e| format!("hms oauth: {e}"))?;
    let response = client
        .post("https://oauth-login.cloud.huawei.com/oauth2/v3/token")
        .form(&[
            ("client_id", app),
            ("client_secret", secret),
            ("grant_type", "client_credentials"),
        ])
        .send()
        .await
        .map_err(|e| format!("hms oauth: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("hms oauth: HTTP {}", response.status().as_u16()));
    }
    let bytes = provider_body(response)
        .await
        .map_err(|e| format!("hms oauth decode: {e}"))?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("hms oauth decode: {e}"))?;
    hms_token(&value, now())
}

fn hms_token(value: &serde_json::Value, at: u64) -> Result<String, String> {
    let missing = "hms oauth: empty access_token (bad app id/secret)";
    let token = oauth_token(value, at, missing)?;
    Ok(token.value)
}

fn pem(raw: &str) -> Result<(String, Vec<u8>), String> {
    use base64::engine::general_purpose::STANDARD;
    let (_, rest) = raw.split_once("-----BEGIN ").ok_or("not PEM-encoded")?;
    let (kind, rest) = rest.split_once("-----").ok_or("not PEM-encoded")?;
    let (data, _) = rest
        .split_once(&format!("-----END {kind}-----"))
        .ok_or("not PEM-encoded")?;
    Ok((
        kind.into(),
        STANDARD
            .decode(data.split_whitespace().collect::<String>())
            .map_err(|_| "not PEM-encoded")?,
    ))
}
async fn fcm_oauth(sa: &serde_json::Value) -> Result<Token, String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let key_error="private key should be a PEM or plain PKCS1 or PKCS8; parse error: asn1: syntax error: sequence truncated";
    let (kind, key) = pem(sa["private_key"].as_str().unwrap_or_default()).map_err(|_| key_error)?;
    let key = if kind == "RSA PRIVATE KEY" {
        ring::signature::RsaKeyPair::from_der(&key)
    } else {
        ring::signature::RsaKeyPair::from_pkcs8(&key)
    }
    .map_err(|_| key_error)?;
    let mut header = serde_json::json!({"alg":"RS256","typ":"JWT"});
    let kid = sa["private_key_id"].as_str().unwrap_or_default();
    if !kid.is_empty() {
        header["kid"] = kid.into();
    }
    let endpoint = sa["token_uri"]
        .as_str()
        .filter(|v| !v.is_empty())
        .unwrap_or("https://oauth2.googleapis.com/token");
    let issued_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let claims = serde_json::json!({"iss":sa["client_email"].as_str().unwrap_or_default(),"scope":"https://www.googleapis.com/auth/firebase.messaging","aud":endpoint,"exp":issued_at+3600,"iat":issued_at});
    let unsigned = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        unsigned.as_bytes(),
        &mut signature,
    )
    .map_err(|_| "could not sign JWT")?;
    let assertion = format!("{unsigned}.{}", URL_SAFE_NO_PAD.encode(signature));
    let response = provider_client()
        .map_err(|e| format!("oauth2: cannot fetch token: {}", e.without_url()))?
        .post(endpoint)
        .form(&[
            ("assertion", assertion.as_str()),
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
        ])
        .send()
        .await
        .map_err(|e| format!("oauth2: cannot fetch token: {}", e.without_url()))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("oauth2: cannot fetch token: {status}"));
    }
    let bytes = provider_body(response)
        .await
        .map_err(|e| format!("oauth2: {e}"))?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    fcm_token(&value, now())
}
fn fcm_token(value: &serde_json::Value, at: u64) -> Result<Token, String> {
    oauth_token(value, at, "oauth2: server response missing access_token")
}
fn oauth_token(value: &serde_json::Value, at: u64, missing: &'static str) -> Result<Token, String> {
    let access = bearer_token(value, missing)?;
    // RFC 6749 permits an omitted lifetime. Use such a token only once.
    let expires = value
        .get("expires_in")
        .map(|ttl| {
            ttl.as_u64()
                .or_else(|| {
                    ttl.as_str()
                        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))?
                        .parse()
                        .ok()
                })
                .filter(|seconds| *seconds > 0)
                .and_then(|seconds| at.checked_add(seconds))
                .ok_or("oauth2: invalid expires_in")
        })
        .transpose()?;
    Ok(Token {
        value: access.into(),
        expires,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn provider_body_limit_applies_before_appending_each_chunk() -> Result<(), &'static str> {
        let mut body = Vec::new();
        assert_eq!(
            append_provider_chunk(&mut body, &vec![0; PROVIDER_BODY_LIMIT + 1]),
            Err("response too large")
        );
        assert!(body.is_empty());
        append_provider_chunk(&mut body, &vec![0; PROVIDER_BODY_LIMIT - 1])?;
        assert_eq!(
            append_provider_chunk(&mut body, b"ab"),
            Err("response too large")
        );
        assert_eq!(body.len(), PROVIDER_BODY_LIMIT - 1);
        append_provider_chunk(&mut body, b"a")?;
        assert_eq!(body.len(), PROVIDER_BODY_LIMIT);
        assert_eq!(
            append_provider_chunk(&mut body, b"b"),
            Err("response too large")
        );
        assert_eq!(body.last(), Some(&b'a'));
        Ok(())
    }

    #[test]
    fn hex_payload_limits_count_encoded_values_and_fcm_key() {
        for (limit, size) in [(FCM_DATA_VALUE_BYTES, 2046), (HMS_DATA_BYTES, 2048)] {
            assert_eq!(hex(&vec![0xab; size], limit), Some("ab".repeat(size)));
            assert_eq!(hex(&vec![0xab; size + 1], limit), None);
        }
    }

    #[test]
    fn oauth_errors_override_tokens_for_both_providers() {
        let response = json!({
            "access_token": "fixture",
            "expires_in": 60,
            "error": "invalid_client",
            "error_description": "private information"
        });
        let expected = Some("oauth2: conflicting token and error response");
        assert_eq!(fcm_token(&response, 100).err().as_deref(), expected);
        assert_eq!(hms_token(&response, 100).err().as_deref(), expected);
    }

    #[test]
    fn hms_rejects_expired_or_invalid_lifetimes_before_use() -> Result<(), String> {
        let mut response = json!({"access_token": "fixture"});
        assert_eq!(hms_token(&response, 100)?, "fixture");
        for ttl in [
            json!(0),
            json!("0"),
            json!(-1),
            json!(null),
            json!(u64::MAX),
        ] {
            response["expires_in"] = ttl;
            assert_eq!(
                hms_token(&response, 100).err().as_deref(),
                Some("oauth2: invalid expires_in")
            );
        }
        response["expires_in"] = json!("60");
        assert_eq!(hms_token(&response, 100)?, "fixture");
        Ok(())
    }

    #[test]
    fn oauth_requires_bearer_when_token_type_is_present() -> Result<(), String> {
        let mut response = json!({"access_token": "fixture", "expires_in": 60});
        assert!(fcm_token(&response, 100)?.reusable(100));
        response["token_type"] = json!("bEaReR");
        assert!(fcm_token(&response, 100)?.reusable(100));
        for kind in [
            json!("MAC"),
            json!("Bearer "),
            json!(""),
            json!(null),
            json!(1),
        ] {
            response["token_type"] = kind;
            assert_eq!(
                fcm_token(&response, 100).err().as_deref(),
                Some("oauth2: invalid bearer token type")
            );
        }
        Ok(())
    }

    #[test]
    fn oauth_rejects_malformed_bearer_tokens_before_caching() -> Result<(), String> {
        for access in ["a\rb", "a\nb", "a b", "a=b", "==", "a\0"] {
            let response = json!({"access_token": access, "expires_in": 60});
            assert_eq!(
                fcm_token(&response, 100).err().as_deref(),
                Some("oauth2: invalid bearer token")
            );
        }
        let response = json!({"access_token": "Az09-._~+/=="});
        assert_eq!(fcm_token(&response, 100)?.value, "Az09-._~+/==");
        Ok(())
    }

    #[test]
    fn fcm_cache_requires_a_valid_lifetime_and_discards_rejected_tokens() -> Result<(), String> {
        let mut response = json!({"access_token": "fixture"});
        assert!(!fcm_token(&response, 100)?.reusable(100));
        for ttl in [
            json!(0),
            json!(-1),
            json!("+60"),
            json!("bad"),
            json!(null),
            json!(u64::MAX),
        ] {
            response["expires_in"] = ttl;
            assert_eq!(
                fcm_token(&response, 100).err().as_deref(),
                Some("oauth2: invalid expires_in")
            );
        }
        for ttl in [json!(60), json!("60")] {
            response["expires_in"] = ttl;
            let token = fcm_token(&response, 100)?;
            assert!(token.reusable(149));
            assert!(!token.reusable(150));
            let mut cache = Some(token);
            assert_eq!(fcm_result(&mut cache, 200, b"{}"), Ok(()));
            assert!(cache.is_some());
            assert_eq!(
                fcm_result(&mut cache, 503, &[]),
                Err("fcm: HTTP 503".into())
            );
            assert!(cache.is_some());
            assert_eq!(
                fcm_result(&mut cache, 401, &[]),
                Err("fcm: HTTP 401".into())
            );
            assert!(cache.is_none());
        }
        Ok(())
    }

    #[test]
    fn fcm_only_retires_an_explicitly_unregistered_device() {
        let mut cache = None;
        for body in [
            "",
            r#"{"error":{"status":"NOT_FOUND"}}"#,
            r#"{"error":{"details":[{"errorCode":"UNREGISTERED"}]}}"#,
        ] {
            assert_eq!(
                fcm_result(&mut cache, 404, body.as_bytes()),
                Err("fcm: HTTP 404".into())
            );
        }
        let body = br#"{"error":{"details":[{
            "@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError",
            "errorCode":"UNREGISTERED"
        }]}}"#;
        assert_eq!(
            fcm_result(&mut cache, 503, body),
            Err("fcm: HTTP 503".into())
        );
        assert_eq!(
            fcm_result(&mut cache, 404, body),
            Err("fcm: HTTP 404: push: device token no longer registered".into())
        );
    }

    #[test]
    fn hms_requires_positive_acknowledgement_and_omits_response_text() {
        for body in [
            "",
            "{",
            "{}",
            r#"{"code":80000000}"#,
            r#"{"code":""}"#,
            r#"{"code":"private information"}"#,
        ] {
            assert_eq!(
                hms_result(body.as_bytes()),
                Err("hms: invalid response".into())
            );
        }
        assert_eq!(hms_result(br#"{"code":"80000000"}"#), Ok(()));
        assert_eq!(
            hms_result(br#"{"code":"80200001","msg":"private information"}"#),
            Err("hms rejected: 80200001".into())
        );
        assert_eq!(
            hms_result(br#"{"code":"80300007"}"#),
            Err("hms rejected 80300007: push: device token no longer registered".into())
        );
    }
}
