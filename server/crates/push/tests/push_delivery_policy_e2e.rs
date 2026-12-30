#![forbid(unsafe_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::elliptic_curve::sec1::ToSec1Point;
use serde_json::json;
use setjoin_push::{build, Set};
use std::{env, future::Future, process::Command, time::Duration};

const SIGNING_KEY: [u8; 32] = [7; 32];

// build() reads process-wide settings. Run the same Rust case in a clean provider
// environment so parallel cases never mutate or use the operator's credentials.
fn isolated(name: &str, case: impl Future<Output = ()>) {
    isolated_with_vapid(name, SIGNING_KEY, "ops@example.org", case);
}

fn isolated_with_vapid(name: &str, key: [u8; 32], subject: &str, case: impl Future<Output = ()>) {
    const CHILD: &str = "SETJOIN_PUSH_POLICY_CASE";
    if env::var(CHILD).as_deref() == Ok(name) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(10), case)
                    .await
                    .expect("transport did not return control to the worker");
            });
        return;
    }
    let output = Command::new(env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(CHILD, name)
        .env("VAPID_PRIVATE_KEY", URL_SAFE_NO_PAD.encode(key))
        .env("VAPID_SUBJECT", subject)
        .env_remove("APNS_CERT_PATH")
        .env_remove("APNS_PRODUCTION")
        .env_remove("FCM_SERVICE_ACCOUNT_FILE")
        .env_remove("HMS_APP_ID")
        .env("MAILCTL_TEST_WEBPUSH_LOOPBACK", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{output:?}"
    );
}

fn subscription(endpoint: &str) -> String {
    let receiver = p256::SecretKey::from_slice(&[9; 32]).unwrap();
    let point = receiver.public_key().to_sec1_point(false);
    json!({
        "endpoint": endpoint,
        "keys": {
            "p256dh": URL_SAFE_NO_PAD.encode(point.as_bytes()),
            "auth": URL_SAFE_NO_PAD.encode([5; 16])
        }
    })
    .to_string()
}

async fn refusal(set: &mut Set, device: &str, payload: &[u8]) -> String {
    set.send("webpush", device, payload)
        .await
        .expect("Web Push must be configured")
        .expect_err("delivery must fail closed")
}

#[test]
fn invalid_vapid_scalar_cannot_configure_webpush() {
    isolated_with_vapid(
        "invalid_vapid_scalar_cannot_configure_webpush",
        [0; 32],
        "ops@example.org",
        async {
            let (set, statuses) = build();
            assert!(!set.any());
            assert_eq!(statuses[0].provider, "webpush");
            assert_eq!(statuses[0].state, "invalid");
        },
    );
}

#[test]
fn invalid_vapid_subject_cannot_configure_webpush() {
    isolated_with_vapid(
        "invalid_vapid_subject_cannot_configure_webpush",
        SIGNING_KEY,
        "mailto:mailto:ops@example.org",
        async {
            let (set, statuses) = build();
            assert!(!set.any());
            assert_eq!(statuses[0].provider, "webpush");
            assert_eq!(statuses[0].state, "invalid");
            assert!(!statuses[0].detail.contains("ops@example.org"));
        },
    );
}

#[test]
fn payload_limit_counts_encoded_bytes() {
    isolated("payload_limit_counts_encoded_bytes", async {
        let (mut set, _) = build();
        // A hostless URI gives a deterministic error after record encryption.
        let device = subscription("urn:example:subscription");
        let mut payload = "界".repeat(1331);
        assert_eq!(
            refusal(&mut set, &device, payload.as_bytes()).await,
            "webpush send: missing endpoint host"
        );
        payload.push('!');
        assert_eq!(
            refusal(&mut set, &device, payload.as_bytes()).await,
            "webpush send: payload too large"
        );
    });
}

#[test]
fn reserved_destinations_hide_capabilities() {
    isolated("reserved_destinations_hide_capabilities", async {
        let (mut set, _) = build();
        for origin in [
            "https://192.0.2.1",
            "http://198.51.100.254:8080",
            "https://203.0.113.42",
        ] {
            let device = subscription(&format!("{origin}/private-channel?token=opaque"));
            assert_eq!(
                refusal(&mut set, &device, b"private notification").await,
                format!(
                    "webpush send: Post \"{origin}/[redacted]\": URL is not allowed (must be http/https to a public host)"
                )
            );
        }
    });
}

#[test]
fn invalid_endpoint_components_never_reach_transport() {
    isolated("invalid_endpoint_components_never_reach_transport", async {
        let (mut set, _) = build();
        for endpoint in [
            "ftp://example.invalid/channel",
            "custom://example.invalid:443/channel",
            "https://user@example.invalid/channel",
            "https://example.invalid/channel#fragment",
            "https://@192.0.2.1/channel",
            "https:/192.0.2.1/channel",
            "https:///192.0.2.1/channel",
            "https://192.0.2.1/chan\nnel",
            "https://192.0.2.1/chan\\nel",
            "https://192.0.2.1/channel ",
            "https://192.0.2.1/a/./channel",
            "https://192.0.2.1/a/../channel",
            "https://192.0.2.1/a/%2E/channel",
            "https://192.0.2.1/a/.%2e/channel",
            "https://192.0.2.1/a/%2E./channel",
            "https://192.0.2.1/a/%2e%2E/channel",
            "https://192.0.2.1/a<channel>",
            "https://192.0.2.1/channel?key=a'b",
            "https://192.0.2.1/channel%",
            "https://192.0.2.1/channel%2?next=a",
            "https://192.0.2.1/channel?key=%xz",
        ] {
            assert_eq!(
                refusal(&mut set, &subscription(endpoint), b"").await,
                "webpush send: invalid endpoint"
            );
        }
        let device = subscription("https://192.0.2.1/a%2eb/channel?next=/../&key=a%27b%25");
        assert_eq!(
            refusal(&mut set, &device, b"").await,
            "webpush send: Post \"https://192.0.2.1/[redacted]\": URL is not allowed (must be http/https to a public host)"
        );
    });
}

#[test]
fn webpush_requires_exact_authentication_secret_length() {
    isolated(
        "webpush_requires_exact_authentication_secret_length",
        async {
            let (mut set, _) = build();
            let mut device: serde_json::Value =
                serde_json::from_str(&subscription("urn:example:subscription")).unwrap();
            device["keys"].as_object_mut().unwrap().remove("auth");
            for len in [None, Some(0), Some(15), Some(17)] {
                if let Some(len) = len {
                    device["keys"]["auth"] = json!(URL_SAFE_NO_PAD.encode(vec![5; len]));
                }
                assert_eq!(
                    refusal(&mut set, &device.to_string(), b"").await,
                    "webpush send: invalid authentication secret"
                );
            }
        },
    );
}

#[test]
fn webpush_rejects_malformed_key_encodings() {
    isolated("webpush_rejects_malformed_key_encodings", async {
        let (mut set, _) = build();
        let mut sub: serde_json::Value =
            serde_json::from_str(&subscription("urn:example:subscription")).unwrap();
        for (field, padding, error) in [
            ("auth", "==", "webpush send: invalid authentication secret"),
            ("p256dh", "=", "webpush send: invalid public key"),
        ] {
            let raw = sub["keys"][field].as_str().unwrap().to_owned();
            for invalid in [format!("{raw}{padding}="), format!("\r\n{raw}")] {
                sub["keys"][field] = json!(invalid);
                assert_eq!(refusal(&mut set, &sub.to_string(), b"").await, error);
            }
            sub["keys"][field] = json!(format!("{raw}{padding}"));
        }
        assert_eq!(
            refusal(&mut set, &sub.to_string(), b"").await,
            "webpush send: missing endpoint host"
        );
        sub["keys"]["auth"] = json!(format!("{}B", "A".repeat(21)));
        assert_eq!(
            refusal(&mut set, &sub.to_string(), b"").await,
            "webpush send: invalid authentication secret"
        );
    });
}

#[test]
fn malformed_subscriptions_fail_before_delivery() {
    isolated("malformed_subscriptions_fail_before_delivery", async {
        let (mut set, _) = build();
        let device = subscription("relative/channel");
        assert_eq!(
            refusal(&mut set, &device, b"").await,
            "webpush send: relative URL without a base"
        );
        let mut invalid: serde_json::Value = serde_json::from_str(&device).unwrap();
        invalid["keys"]["p256dh"] = json!(URL_SAFE_NO_PAD.encode([0; 65]));
        assert_eq!(
            refusal(&mut set, &invalid.to_string(), b"").await,
            "webpush send: invalid public key"
        );
        assert!(refusal(&mut set, "{", b"")
            .await
            .starts_with("webpush subscription:"));
    });
}

#[cfg(feature = "test-loopback")]
fn assert_vapid(headers: &str, origin: &str, subject: &str) {
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};

    let mut values = headers.lines().filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("authorization")
            .then(|| value.trim())
    });
    let authorization = values.next().unwrap();
    assert!(values.next().is_none());
    let (token, key) = authorization
        .strip_prefix("vapid t=")
        .unwrap()
        .split_once(", k=")
        .unwrap();
    let advertised = URL_SAFE_NO_PAD.decode(key).unwrap();
    let signer = p256::SecretKey::from_slice(&SIGNING_KEY).unwrap();
    let expected = signer.public_key().to_sec1_point(false);
    assert_eq!(advertised.as_slice(), expected.as_bytes());

    let (signed, signature) = token.rsplit_once('.').unwrap();
    let signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, advertised)
        .verify(signed.as_bytes(), &signature)
        .unwrap();
    let (header, claims) = signed.split_once('.').unwrap();
    let decode = |part: &str| {
        let bytes = URL_SAFE_NO_PAD.decode(part).unwrap();
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
    };
    assert_eq!(decode(header), json!({"typ": "JWT", "alg": "ES256"}));
    let claims = decode(claims);
    assert_eq!(claims["aud"], origin);
    assert_eq!(claims["sub"], subject);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expiry = claims["exp"].as_u64().unwrap();
    assert!(now < expiry && expiry <= now + 86400);
}

#[cfg(feature = "test-loopback")]
async fn deliver_once(status: u16, payload: &[u8]) -> Result<(), String> {
    deliver_with_subject(status, payload, "mailto:ops@example.org").await
}

// The production build refuses local peers. With the crate's explicit opt-in,
// receive one real encrypted POST and close the listener before responding.
#[cfg(feature = "test-loopback")]
async fn deliver_with_subject(
    status: u16,
    payload: &[u8],
    expected_subject: &'static str,
) -> Result<(), String> {
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let device = subscription(&format!("{origin}/channel"));
    let peer = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        drop(listener);
        let mut stream = BufReader::new(stream);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(stream.read_line(&mut headers).await.unwrap(), 0);
        }
        assert_vapid(&headers, &origin, expected_subject);
        let headers = headers.to_ascii_lowercase();
        assert!(headers.starts_with("post /channel http/1.1\r\n"));
        assert!(headers.contains("\r\ncontent-encoding: aes128gcm\r\n"));
        assert!(headers.contains("\r\nttl: 60\r\n"));
        assert!(headers.contains("\r\ncontent-length: 4096\r\n"));
        let mut record = [0; 4096];
        stream.read_exact(&mut record).await.unwrap();
        assert_eq!(&record[16..20], &4096_u32.to_be_bytes());
        assert_eq!(record[20], 65);
        let response = format!(
            "HTTP/1.1 {status} Response\r\nRetry-After: 120\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        record
    });
    let result = build().0.send("webpush", &device, payload).await.unwrap();
    let record = peer.await.unwrap();
    assert!(!record
        .windows(payload.len())
        .any(|window| window == payload));
    result
}

#[cfg(feature = "test-loopback")]
#[test]
fn vapid_advertises_signing_key_and_signs_default_contact() {
    isolated_with_vapid(
        "vapid_advertises_signing_key_and_signs_default_contact",
        SIGNING_KEY,
        "",
        async {
            deliver_with_subject(201, b"notification", "mailto:admin@localhost")
                .await
                .unwrap();
        },
    );
}

#[cfg(feature = "test-loopback")]
#[test]
fn encrypted_record_hides_content_and_length() {
    isolated("encrypted_record_hides_content_and_length", async {
        deliver_once(201, b"private notification").await.unwrap();
        deliver_once(201, &[42; 3993]).await.unwrap();
    });
}

#[cfg(feature = "test-loopback")]
#[test]
fn only_gone_subscriptions_signal_revocation() {
    isolated("only_gone_subscriptions_signal_revocation", async {
        for status in [404, 410] {
            assert_eq!(
                deliver_once(status, b"private notification").await,
                Err(format!(
                    "webpush gone {status}: push: device token no longer registered"
                ))
            );
        }
    });
}

#[cfg(feature = "test-loopback")]
#[test]
fn transient_failures_return_to_worker_without_transport_backoff() {
    isolated(
        "transient_failures_return_to_worker_without_transport_backoff",
        async {
            for status in [101, 429, 503] {
                assert_eq!(
                    deliver_once(status, b"private notification").await,
                    Err(format!("webpush: HTTP {status}"))
                );
            }
        },
    );
}
