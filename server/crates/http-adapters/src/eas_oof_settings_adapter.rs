//! Unmounted ActiveSync Settings adapter for a single Oof Get or Set.
//! The host serializes access to the authenticated mailbox/device partnership
//! and persists policy denials and wipe transitions even on failure.
#![forbid(unsafe_code)]

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{
    HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, WWW_AUTHENTICATE,
    X_CONTENT_TYPE_OPTIONS,
};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_http_wire::{
    eas_oof_and_settings as settings, eas_policy::DeviceState, eas_provision as provision, input,
    query, response::Body,
};

const MEDIA_TYPE: &str = "application/vnd.ms-sync.wbxml";
const MAX_QUERY_BYTES: usize = 4096;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

#[derive(Default)]
pub struct EasOofSettingsAdapter {
    pub enabled: bool,
}

/// Supply only for a verified partnership. Query fields never establish identity.
pub struct Session<'a, 'policy> {
    pub provisioner: &'a mut provision::Provisioner<'policy>,
    pub evidence: DeviceState<'a>,
}

pub enum Reply<'a> {
    Get(settings::GetResponse<'a>),
    SetCommitted,
}

impl EasOofSettingsAdapter {
    /// The host must authorize the operation, sanitize HTML, and report
    /// SetCommitted only after a known commit. Apply any intervening policy
    /// changes and refresh trusted evidence on the same session before returning.
    pub async fn handle<'a, 's, 'p>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        session: Option<Session<'s, 'p>>,
        execute: impl FnOnce(settings::Operation<'_>, &mut Session<'s, 'p>) -> Option<Reply<'a>>,
    ) -> Response<Body> {
        let result = match session {
            _ if !self.enabled => Err(StatusCode::NOT_FOUND),
            None => Err(StatusCode::UNAUTHORIZED),
            Some(mut session) => session.process(request, execute).await,
        };
        let (status, bytes) = match result {
            Ok(bytes) => (StatusCode::OK, Bytes::from(bytes)),
            Err(status) => (status, Bytes::new()),
        };
        let mut response = Response::new(Full::new(bytes).map_err(|never| match never {}).boxed());
        *response.status_mut() = status;
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        match status {
            StatusCode::OK => {
                headers.insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
            }
            StatusCode::UNAUTHORIZED => {
                headers.insert(
                    WWW_AUTHENTICATE,
                    HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
                );
            }
            StatusCode::METHOD_NOT_ALLOWED => {
                headers.insert(ALLOW, HeaderValue::from_static("POST"));
            }
            _ => {}
        }
        response
    }
}

fn header<'a, B>(request: &'a Request<B>, name: &str) -> Option<&'a str> {
    let mut values = request.headers().get_all(name).iter();
    let value = values.next()?;
    if value.len() > MEDIA_TYPE.len() || values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

fn check_command<B>(request: &Request<B>) -> Result<(), StatusCode> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if request.headers().contains_key(CONTENT_ENCODING)
        || !header(request, "content-type").is_some_and(|v| v.eq_ignore_ascii_case(MEDIA_TYPE))
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if !matches!(
        header(request, "ms-asprotocolversion"),
        Some("14.0" | "14.1" | "16.0" | "16.1")
    ) {
        return Err(BAD);
    }
    let raw = request.uri().query().ok_or(BAD)?;
    if raw.len() > MAX_QUERY_BYTES {
        return Err(StatusCode::URI_TOO_LONG);
    }
    let (pairs, malformed) = query::parse_query(Some(raw));
    let mut commands = pairs.iter().filter(|(k, _)| k.eq_ignore_ascii_case("Cmd"));
    let (name, value) = commands.next().ok_or(BAD)?;
    if malformed || name != "Cmd" || value != "Settings" || commands.next().is_some() {
        return Err(BAD);
    }
    Ok(())
}

impl Session<'_, '_> {
    async fn process<'a>(
        &mut self,
        mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        execute: impl FnOnce(settings::Operation<'_>, &mut Self) -> Option<Reply<'a>>,
    ) -> Result<Vec<u8>, StatusCode> {
        check_command(&request)?;
        // Zero is never issued. Even a missing or ambiguous key must let
        // trusted telemetry trigger a wipe before polling the request body.
        let key = header(&request, "x-ms-policykey")
            .and_then(|s| provision::parse_policy_key(s).ok())
            .unwrap_or(provision::PolicyKey(0));
        if let Err(error) = self.provisioner.verify(key, &self.evidence) {
            return self.policy_error(error);
        }
        let bytes = input::read_body(&mut request, settings::MAX_SETTINGS_BYTES)
            .await
            .map_err(|code| match code {
                413 => StatusCode::PAYLOAD_TOO_LARGE,
                _ => BAD,
            })?;
        let command = match settings::decode_request(&bytes, self.provisioner, key, &self.evidence)
        {
            Ok(command) => command,
            Err(settings::Error::Provision(error)) => return self.policy_error(error),
            Err(settings::Error::TooLarge | settings::Error::ReplyTooLarge) => {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            Err(_) => return Err(BAD),
        };

        // Both encoders consume the verified request, recheck its original
        // key and reject a mismatched operation or representation.
        let encoded = match execute(command.operation(), self).ok_or(UNAVAILABLE)? {
            Reply::Get(reply) => {
                command.encode_get_response(self.provisioner, &self.evidence, reply)
            }
            Reply::SetCommitted => command.encode_set_response(self.provisioner, &self.evidence),
        };
        match encoded {
            Ok(bytes) => Ok(bytes),
            Err(settings::Error::Provision(error)) => self.policy_error(error),
            Err(_) => Err(UNAVAILABLE),
        }
    }

    fn policy_error(&mut self, error: provision::Error) -> Result<Vec<u8>, StatusCode> {
        if error != provision::Error::WipePending {
            return Err(StatusCode::FORBIDDEN);
        }
        // Record issuance in the provisioner. Only Provision may accept an ACK.
        match self
            .provisioner
            .handle(provision::Request::RequestPolicy, &self.evidence)
        {
            Ok(wipe @ provision::Response::RemoteWipe) => wipe.encode().map_err(|_| UNAVAILABLE),
            _ => Err(UNAVAILABLE),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_http_wire::{
        eas_policy::{DevicePolicy, PinEvidence, ProvisionDoc, Software, Version, VersionRule},
        ews_oof_settings::{OofSettings, Reply as EwsReply},
    };
    use settings::{BodyType, GetResponse, OofState, Operation};

    const ON: EasOofSettingsAdapter = EasOofSettingsAdapter { enabled: true };
    const GET: &[u8] = b"\x03\x01\x6a\0\0\x12\x45\x49\x47\x53\x03TEXT\0\x01\x01\x01\x01";
    const HTML: &[u8] = b"\x03\x01\x6a\0\0\x12\x45\x49\x47\x53\x03HTML\0\x01\x01\x01\x01";
    const SET: &[u8] = b"\x03\x01\x6a\0\0\x12\x45\x49\x48\x4a\x030\0\x01\x01\x01\x01";
    const SET_OK: &[u8] = b"\x03\x01\x6a\0\0\x12\x45\x46\x031\0\x01\x49\x46\x031\0\x01\x01\x01";
    const STORED: OofSettings<'static> = OofSettings {
        state: OofState::Enabled,
        duration: None,
        external_audience: settings::ExternalAudience::None,
        internal_reply: Some(EwsReply {
            language: None,
            message: "staff",
        }),
        external_reply: None,
    };
    const RULE: VersionRule<'static> = VersionRule {
        id: "client",
        minimum: Version([1, 0, 0, 0]),
        allowed_versions: None,
    };
    const POLICY: DevicePolicy<'static> = DevicePolicy {
        provision: ProvisionDoc {
            min_pin_length: 6,
            allow_simple_pin: false,
            alphanumeric_min_groups: None,
            pin_expiration_days: 90,
            max_failed_attempts: 5,
            require_device_encryption: true,
            max_inactivity_seconds: 300,
        },
        operating_systems: &[RULE],
        applications: &[RULE],
    };
    const SOFTWARE: Software<'static> = Software {
        id: "client",
        version: "1",
    };
    const EVIDENCE: DeviceState<'static> = DeviceState {
        pin: Some(PinEvidence {
            length: 6,
            simple: false,
            alphanumeric: false,
            character_groups: 1,
            age_days: 1,
        }),
        failed_attempts: Some(0),
        encrypted: Some(true),
        inactivity_lock_seconds: Some(60),
        os: SOFTWARE,
        app: SOFTWARE,
    };

    fn active() -> provision::Provisioner<'static> {
        let mut device = provision::Provisioner::new(POLICY).unwrap();
        device
            .handle(provision::Request::RequestPolicy, &EVIDENCE)
            .unwrap();
        let ack = provision::Request::AckPolicy(
            provision::PolicyKey(1),
            provision::PolicyStatus::Applied,
        );
        assert_eq!(
            device.handle(ack, &EVIDENCE),
            Ok(provision::Response::Provisioned(provision::PolicyKey(2)))
        );
        device
    }

    fn session<'a>(device: &'a mut provision::Provisioner<'static>) -> Session<'a, 'static> {
        Session {
            provisioner: device,
            evidence: EVIDENCE,
        }
    }

    fn post(bytes: impl Into<Bytes>) -> Request<Full<Bytes>> {
        Request::post("/Microsoft-Server-ActiveSync?Cmd=Settings&User=ignored&DeviceId=ignored")
            .header("MS-ASProtocolVersion", "16.1")
            .header(CONTENT_TYPE, MEDIA_TYPE)
            .header("X-MS-PolicyKey", "2")
            .body(Full::new(bytes.into()))
            .unwrap()
    }

    fn unread() -> Request<impl hyper::body::Body<Data = Bytes> + Unpin> {
        post(GET).map(|body| body.inspect_frame(|_| panic!("unexpected body read")))
    }

    fn unexpected(_: Operation<'_>, _: &mut Session<'_, '_>) -> Option<Reply<'static>> {
        panic!("unexpected mailbox dispatch")
    }

    async fn check(response: Response<Body>, status: u16) -> Bytes {
        assert_eq!(response.status(), status);
        let (parts, body) = response.into_parts();
        assert_eq!(parts.headers[CACHE_CONTROL], "no-store");
        assert_eq!(parts.headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
        let bytes = body.collect().await.unwrap().to_bytes();
        if status == 200 {
            assert_eq!(parts.headers[CONTENT_TYPE], MEDIA_TYPE);
            assert!(!bytes.is_empty());
        } else {
            assert!(bytes.is_empty());
            assert!(!parts.headers.contains_key(CONTENT_TYPE));
        }
        bytes
    }

    #[tokio::test]
    async fn disabled_then_authentication_then_method_and_media_before_policy() {
        let invalid = || {
            let mut request = unread();
            request.headers_mut().remove(CONTENT_TYPE);
            request
        };
        let off = EasOofSettingsAdapter::default();
        check(off.handle(invalid(), None, unexpected).await, 404).await;
        let response = ON.handle(invalid(), None, unexpected).await;
        assert!(response.headers().contains_key(WWW_AUTHENTICATE));
        check(response, 401).await;

        let mut device = active();
        let mut get = unread();
        *get.method_mut() = Method::GET;
        let response = ON.handle(get, Some(session(&mut device)), unexpected).await;
        assert_eq!(response.headers()[ALLOW], "POST");
        check(response, 405).await;

        let mut duplicate = unread();
        duplicate
            .headers_mut()
            .append(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        let mut encoded = unread();
        encoded
            .headers_mut()
            .insert(CONTENT_ENCODING, HeaderValue::from_static("identity"));
        for request in [invalid(), duplicate, encoded] {
            let mut context = session(&mut device);
            context.evidence.failed_attempts = Some(POLICY.provision.max_failed_attempts);
            check(ON.handle(request, Some(context), unexpected).await, 415).await;
            assert_eq!(device.state(), provision::State::Active);
        }
    }

    #[tokio::test]
    async fn requires_unambiguous_settings_command_and_version() {
        let mut device = active();
        for query in [
            "Cmd=Provision",
            "cmd=Settings",
            "Cmd=Settings&%43md=Settings",
            "Cmd=Settings&bad=%zz",
        ] {
            let mut request = unread();
            *request.uri_mut() = format!("/?{query}").parse().unwrap();
            check(
                ON.handle(request, Some(session(&mut device)), unexpected)
                    .await,
                400,
            )
            .await;
        }
        let mut request = unread();
        *request.uri_mut() = format!("/?Cmd=Settings&x={}", "x".repeat(MAX_QUERY_BYTES))
            .parse()
            .unwrap();
        check(
            ON.handle(request, Some(session(&mut device)), unexpected)
                .await,
            414,
        )
        .await;
        let mut request = unread();
        request
            .headers_mut()
            .append("ms-asprotocolversion", HeaderValue::from_static("16.1"));
        check(
            ON.handle(request, Some(session(&mut device)), unexpected)
                .await,
            400,
        )
        .await;
    }

    #[tokio::test]
    async fn only_one_canonical_final_key_admits_body_reads() {
        let mut device = active();
        for keys in [
            &[][..],
            &["0"],
            &["1"],
            &["3"],
            &["02"],
            &["2,2"],
            &["2", "2"],
        ] {
            let mut request = unread();
            request.headers_mut().remove("x-ms-policykey");
            for key in keys {
                request
                    .headers_mut()
                    .append("x-ms-policykey", HeaderValue::from_static(key));
            }
            check(
                ON.handle(request, Some(session(&mut device)), unexpected)
                    .await,
                403,
            )
            .await;
        }
        let mut context = session(&mut device);
        context.evidence.encrypted = None;
        check(ON.handle(unread(), Some(context), unexpected).await, 403).await;
        assert_eq!(device.state(), provision::State::Denied);
    }

    #[tokio::test]
    async fn wipe_preempts_missing_key_and_settings_cannot_ack_it() {
        let mut device = active();
        let mut context = session(&mut device);
        context.evidence.failed_attempts = Some(POLICY.provision.max_failed_attempts);
        let mut request = unread();
        request.headers_mut().remove("x-ms-policykey");
        let response = ON.handle(request, Some(context), unexpected).await;
        assert_eq!(
            provision::Response::decode(&check(response, 200).await),
            Ok(provision::Response::RemoteWipe)
        );
        let ack = provision::Request::AckRemoteWipe { success: true };
        let response = ON
            .handle(
                post(ack.encode().unwrap()),
                Some(session(&mut device)),
                unexpected,
            )
            .await;
        assert_eq!(
            provision::Response::decode(&check(response, 200).await),
            Ok(provision::Response::RemoteWipe)
        );
        assert_eq!(device.state(), provision::State::WipePending);
        assert_eq!(
            device.handle(ack, &EVIDENCE),
            Ok(provision::Response::WipeAcked)
        );
        check(
            ON.handle(unread(), Some(session(&mut device)), unexpected)
                .await,
            403,
        )
        .await;
    }

    #[tokio::test]
    async fn rejects_malformed_trailing_and_oversize_wbxml_without_dispatch() {
        let mut device = active();
        for (bytes, status) in [
            (Vec::new(), 400),
            ([GET, &[1]].concat(), 400),
            (vec![0; settings::MAX_SETTINGS_BYTES], 400),
            (vec![0; settings::MAX_SETTINGS_BYTES + 1], 413),
        ] {
            check(
                ON.handle(post(bytes), Some(session(&mut device)), unexpected)
                    .await,
                status,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn get_binds_representation_and_committed_set_returns_only_status() {
        let mut device = active();
        for (bytes, kind, result, marker) in [
            (GET, BodyType::Text, GetResponse::Text(STORED), b"TEXT"),
            (
                HTML,
                BodyType::Html,
                GetResponse::SanitizedHtml(STORED),
                b"HTML",
            ),
        ] {
            let response = ON
                .handle(post(bytes), Some(session(&mut device)), |op, _| {
                    assert_eq!(op, Operation::Get(kind));
                    Some(Reply::Get(result))
                })
                .await;
            let body = check(response, 200).await;
            assert!(body.windows(4).any(|w| w == marker));
            assert_eq!(body.windows(5).filter(|w| *w == b"staff").count(), 1);
        }
        let response = ON
            .handle(post(SET), Some(session(&mut device)), |op, _| {
                assert!(matches!(
                    op,
                    Operation::Set(settings::Set {
                        state: OofState::Disabled,
                        ..
                    })
                ));
                Some(Reply::SetCommitted)
            })
            .await;
        assert_eq!(check(response, 200).await, SET_OK);
    }

    #[tokio::test]
    async fn missing_mismatched_or_invalid_results_fail_closed() {
        let mut device = active();
        for (bytes, reply) in [
            (SET, None),
            (GET, Some(Reply::SetCommitted)),
            (SET, Some(Reply::Get(GetResponse::Text(STORED)))),
            (HTML, Some(Reply::Get(GetResponse::Text(STORED)))),
            (
                GET,
                Some(Reply::Get(GetResponse::Text(OofSettings {
                    state: OofState::Scheduled,
                    ..STORED
                }))),
            ),
        ] {
            check(
                ON.handle(post(bytes), Some(session(&mut device)), |_, _| reply)
                    .await,
                503,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn rechecks_original_key_and_live_evidence_before_get_or_set_success() {
        let mut device = active();
        let response = ON
            .handle(post(GET), Some(session(&mut device)), |_, context| {
                context
                    .provisioner
                    .handle(provision::Request::RequestPolicy, &context.evidence)
                    .unwrap();
                Some(Reply::Get(GetResponse::Text(STORED)))
            })
            .await;
        check(response, 403).await;
        assert_eq!(device.state(), provision::State::TempPolicyKey);

        let mut device = active();
        let response = ON
            .handle(post(SET), Some(session(&mut device)), |_, context| {
                context.evidence.encrypted = Some(false);
                Some(Reply::SetCommitted)
            })
            .await;
        check(response, 403).await;
        assert_eq!(device.state(), provision::State::Denied);

        let mut device = active();
        let response = ON
            .handle(post(GET), Some(session(&mut device)), |_, context| {
                context.provisioner.request_wipe();
                Some(Reply::Get(GetResponse::Text(STORED)))
            })
            .await;
        assert_eq!(
            provision::Response::decode(&check(response, 200).await),
            Ok(provision::Response::RemoteWipe)
        );
        assert_eq!(device.state(), provision::State::WipePending);
    }
}
