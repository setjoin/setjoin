use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request};
use setjoin_meet::{
    http::{handle_webhook, BoxFuture, PublicMeetExecutor},
    livekit::LiveKit,
};
use setjoin_pg::StatementFailure;
use std::sync::Mutex;

struct MockPublicExec {
    events: Mutex<Vec<(String, String, String)>>,
}

impl MockPublicExec {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }
}

impl PublicMeetExecutor for MockPublicExec {
    fn record_recording_event<'a>(
        &'a self,
        room: &'a str,
        egress_id: &'a str,
        event: &'a str,
        _info_json: &'a str,
    ) -> BoxFuture<'a, Result<(), StatementFailure>> {
        Box::pin(async move {
            self.events.lock().unwrap().push((
                room.to_owned(),
                egress_id.to_owned(),
                event.to_owned(),
            ));
            Ok(())
        })
    }

    fn record_participant_event<'a>(
        &'a self,
        room: &'a str,
        event: &'a str,
        participant: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), StatementFailure>> {
        Box::pin(async move {
            self.events.lock().unwrap().push((
                room.to_owned(),
                event.to_owned(),
                participant.unwrap_or("").to_owned(),
            ));
            Ok(())
        })
    }

    fn public_lobby_create<'a>(
        &'a self,
        _slug: &'a str,
        _display_name: &'a str,
    ) -> BoxFuture<'a, Result<String, StatementFailure>> {
        Box::pin(async { Ok("{\"requestId\":1}".to_owned()) })
    }

    fn public_lobby_poll<'a>(
        &'a self,
        _slug: &'a str,
        _request_id: i64,
        _secret: &'a str,
    ) -> BoxFuture<'a, Result<String, StatementFailure>> {
        Box::pin(async { Ok("{\"state\":\"pending\"}".to_owned()) })
    }
}

#[tokio::test]
async fn webhook_verifies_the_exact_body_before_recording_a_participant_event() {
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine,
    };
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    let exec = MockPublicExec::new();
    let lk = LiveKit::new(
        "test-key",
        "test-secret",
        "ws://127.0.0.1:7880",
        false,
        false,
    );
    let body = r#"{"event":"participant_left","room":{"name":"10000000-0000-4000-8000-000000000009"},"participant":{"identity":"u:19"}}"#;
    let claims = serde_json::json!({"iss":"test-key","sha256":STANDARD.encode(Sha256::digest(body.as_bytes()))});
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#);
    let signing_input = format!("{header}.{}", URL_SAFE_NO_PAD.encode(claims.to_string()));
    let mut signer = Hmac::<Sha256>::new_from_slice(b"test-secret").unwrap();
    signer.update(signing_input.as_bytes());
    let token = format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signer.finalize().into_bytes())
    );
    let request = |payload: String| {
        Request::builder()
            .method(Method::POST)
            .uri("/api/meet/webhook")
            .header("authorization", &token)
            .body(
                Full::new(Bytes::from(payload))
                    .map_err(|n| match n {})
                    .boxed(),
            )
            .unwrap()
    };
    let denial = handle_webhook(
        &exec,
        &lk,
        request(format!("{body} ")),
        "https",
        "request".into(),
    )
    .await;
    assert_eq!(denial.status(), 401);
    assert_eq!(denial.headers()["content-type"], "application/problem+json");
    assert!(exec.events.lock().unwrap().is_empty());
    let oversized = handle_webhook(
        &exec,
        &lk,
        request("x".repeat(1024 * 1024 + 1)),
        "https",
        "request".into(),
    )
    .await;
    assert_eq!(oversized.status(), 413);
    assert!(exec.events.lock().unwrap().is_empty());
    let ok = handle_webhook(&exec, &lk, request(body.into()), "https", "request".into()).await;
    assert_eq!(ok.status(), 200);
    assert_eq!(
        exec.events.lock().unwrap().as_slice(),
        &[(
            "10000000-0000-4000-8000-000000000009".into(),
            "participant_left".into(),
            "u:19".into()
        )]
    );
}
