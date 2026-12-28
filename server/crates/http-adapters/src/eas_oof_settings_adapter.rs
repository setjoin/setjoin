//! ActiveSync Settings and mailbox authorization for MeetingResponse and SendMail.
//! The host serializes access to the authenticated mailbox/device partnership
//! and persists policy denials and wipe transitions even on failure.
#![forbid(unsafe_code)]

use crate::eas_command_adapter::{self as command, Command, Reply as CommandReply};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{
    HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, WWW_AUTHENTICATE,
    X_CONTENT_TYPE_OPTIONS,
};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_authz::principals::{DelegatePermission, MailboxAuthority};
use setjoin_contracts::ids::ActorId;
use setjoin_http_wire::{
    eas_meeting_response::{Invitation, MeetingResponse},
    eas_oof_and_settings::{self as settings, ExternalAudience},
    eas_policy::DeviceState,
    eas_provision as provision,
    eas_smart_reply_mime::Owner,
    input, query,
    response::Body,
};
use std::borrow::Cow;

const MEDIA_TYPE: &str = "application/vnd.ms-sync.wbxml";
const MAX_QUERY_BYTES: usize = 4096;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

/// Fresh store evidence for the authenticated user in the represented mailbox.
/// Shared mailboxes can have no owning user.
pub struct MailboxGrant<'a> {
    pub grantee: Owner,
    pub owner_user_id: Option<ActorId>,
    pub authority: &'a MailboxAuthority,
    pub revoked: bool,
}

fn valid_actor(actor: Owner) -> bool {
    actor.tenant_id > 0 && actor.mailbox_id > 0 && actor.user_id > 0
}

impl MailboxGrant<'_> {
    fn matches(&self, actor: Owner) -> bool {
        !self.revoked
            && self.grantee == actor
            && self.authority.is_owner()
                == (self.owner_user_id.map(ActorId::get) == Some(actor.user_id))
    }

    fn executor_for(&self, actor: Owner, command: &Command<'_>) -> Option<Owner> {
        if !self.matches(actor) {
            return None;
        }
        match command {
            Command::MeetingResponse(_) => {
                if !self.authority.has(DelegatePermission::ManageCalendar) {
                    return None;
                }
                Some(Owner {
                    user_id: self.owner_user_id?.get(),
                    ..actor
                })
            }
            Command::SendMail { .. } if self.authority.can_send_as() => Some(actor),
            _ => None,
        }
    }
}

/// Use inside the dispatcher's Mailbox::command callback for these two writes.
/// Serialize lookup and execution with revocation. The writer consumes the
/// pending invitation or records the ClientId with the send in that transaction.
/// Execute MeetingResponse against the attendee copy's owner. SendMail
/// submits as the represented mailbox with the authenticated actor for audit.
pub fn execute_command<'a, 'store>(
    actor: Owner,
    command: Command<'a>,
    mut live: impl FnMut(Owner) -> Option<MailboxGrant<'store>>,
    invitation: impl FnOnce(Owner, MeetingResponse<'a>) -> Option<Invitation<'store>>,
    execute: impl FnOnce(Owner, Command<'a>) -> Option<CommandReply<'store>>,
) -> Option<CommandReply<'store>> {
    if !valid_actor(actor) {
        return None;
    }
    let executor = live(actor)?.executor_for(actor, &command)?;
    if let Command::MeetingResponse(answer) = &command {
        answer.validate().ok()?;
        answer
            .validate_for(executor, &invitation(executor, *answer)?)
            .ok()?;
        // The lookup may have crossed a grant change. Never switch owners.
        if live(actor)?.executor_for(actor, &command)? != executor {
            return None;
        }
    }
    execute(executor, command)
}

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

// Match the device OOF ceiling. Keep fractional seconds for the exclusive end.
const MAX_WINDOW_NS: i128 = 366 * 86_400 * 1_000_000_000;

fn valid_window(
    duration: Option<settings::Duration<'_>>,
    now: jiff::Timestamp,
    scheduling: bool,
) -> bool {
    let Some(duration) = duration else {
        return !scheduling;
    };
    let utc = |value: &str| {
        if !value.ends_with('Z') {
            return None;
        }
        input::time::parse_time(value)
            .ok()
            .map(|t| t.as_nanosecond())
    };
    let (Some(start), Some(end)) = (utc(duration.start), utc(duration.end)) else {
        return false;
    };
    let now = now.as_nanosecond();
    start >= 0
        && start < end
        && end - start <= MAX_WINDOW_NS
        && end - now <= MAX_WINDOW_NS
        && (!scheduling || end > now)
}

// Accept only the attribute-free formatting subset used by the device OOF
// guard. Convert once to plain text and reject unknown markup and entities.
fn plain_reply(reply: settings::Reply<'_>) -> Result<Cow<'_, str>, StatusCode> {
    let (settings::Reply::Text(raw) | settings::Reply::HtmlNeedsSanitization(raw)) = reply;
    if raw.len() > settings::MAX_REPLY_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    if raw.chars().any(|c| {
        (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
            || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}')
    }) {
        return Err(BAD);
    }
    if matches!(reply, settings::Reply::Text(_)) {
        return if raw.contains('<') {
            Err(BAD)
        } else {
            Ok(Cow::Borrowed(raw))
        };
    }
    let mut text = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        match c {
            '<' => {
                let (tag, rest) = chars.as_str().split_once('>').ok_or(BAD)?;
                match tag {
                    "br" | "br/" | "br /" => text.push('\n'),
                    "p" | "/p" | "div" | "/div" => {
                        if !text.is_empty() && !text.ends_with('\n') {
                            text.push('\n');
                        }
                    }
                    "b" | "/b" | "i" | "/i" | "em" | "/em" | "strong" | "/strong" => {}
                    _ => return Err(BAD),
                }
                chars = rest.chars();
            }
            '&' => {
                let (entity, rest) = chars.as_str().split_once(';').ok_or(BAD)?;
                text.push(match entity {
                    "amp" => '&',
                    "quot" => '"',
                    "apos" => '\'',
                    "nbsp" => ' ',
                    _ => return Err(BAD),
                });
                chars = rest.chars();
            }
            _ => text.push(c),
        }
    }
    Ok(Cow::Owned(text))
}

fn clean_message(
    message: Option<settings::Message<'_>>,
) -> Result<Option<Cow<'_, str>>, StatusCode> {
    let Some(message) = message else {
        return Ok(None);
    };
    let text = message.reply.map(plain_reply).transpose()?;
    if message.enabled && text.as_deref().is_none_or(|s| s.trim().is_empty()) {
        return Err(BAD);
    }
    Ok(text)
}

fn plain_message<'a>(
    slot: Option<settings::Message<'_>>,
    text: Option<&'a str>,
) -> Option<settings::Message<'a>> {
    slot.map(|m| settings::Message {
        enabled: m.enabled,
        reply: text.map(settings::Reply::Text),
    })
}

fn validate_get(
    reply: &settings::GetResponse<'_>,
    max_external: ExternalAudience,
) -> Result<(), StatusCode> {
    let (stored, html) = match reply {
        settings::GetResponse::Text(s) => (s, false),
        settings::GetResponse::SanitizedHtml(s) => (s, true),
        settings::GetResponse::UserInformation(_) => return Ok(()),
    };
    if stored.external_audience != ExternalAudience::None
        && max_external != ExternalAudience::All
        && stored.external_audience != max_external
    {
        return Err(DENIED);
    }
    if !valid_window(stored.duration, jiff::Timestamp::now(), false) {
        return Err(UNAVAILABLE);
    }
    for body in [stored.internal_reply, stored.external_reply]
        .into_iter()
        .flatten()
    {
        let reply = if html {
            settings::Reply::HtmlNeedsSanitization(body.message)
        } else {
            settings::Reply::Text(body.message)
        };
        plain_reply(reply).map_err(|_| UNAVAILABLE)?;
    }
    Ok(())
}

impl EasOofSettingsAdapter {
    /// Use the existing WBXML command decoder and device policy checks. Only
    /// the two authorized write commands may reach this mailbox callback.
    pub async fn handle_command<'store>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        session: Option<(Owner, command::Session<'_, '_>)>,
        live: impl FnMut(Owner) -> Option<MailboxGrant<'store>>,
        invitation: impl FnOnce(Owner, MeetingResponse<'_>) -> Option<Invitation<'store>>,
        execute: impl FnOnce(Owner, Command<'_>) -> Option<CommandReply<'store>>,
    ) -> Response<Body> {
        if !self.enabled {
            return Self::response(Err(StatusCode::NOT_FOUND));
        }
        let Some((actor, session)) = session else {
            return Self::response(Err(StatusCode::UNAUTHORIZED));
        };
        if let Err(status) = check_command(&request, &["MeetingResponse", "SendMail"]) {
            return Self::response(Err(status));
        }
        let mut denied = false;
        let response = command::EasCommandAdapter { enabled: true }
            .handle(request, Some(session), |op| {
                denied = true;
                execute_command(actor, op, live, invitation, |executor, op| {
                    denied = false;
                    execute(executor, op)
                })
            })
            .await;
        if denied {
            Self::response(Err(DENIED))
        } else {
            response
        }
    }

    /// Resolve the authenticated owner's grant on both sides of Settings I/O.
    /// Serialize revocation and tenant policy changes with the operation.
    /// Store replies as text, refresh trusted device evidence before returning
    /// and report SetCommitted only after a known commit.
    pub async fn handle_scoped<'a, 's, 'p, 'store>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        session: Option<Session<'s, 'p>>,
        actor: Owner,
        max_external: ExternalAudience,
        mut live: impl FnMut(Owner) -> Option<MailboxGrant<'store>>,
        execute: impl FnOnce(settings::Operation<'_>, &mut Session<'s, 'p>) -> Option<Reply<'a>>,
    ) -> Response<Body> {
        let result = match session {
            _ if !self.enabled => Err(StatusCode::NOT_FOUND),
            None => Err(StatusCode::UNAUTHORIZED),
            Some(mut session) => {
                let mut require_owner = || {
                    if !valid_actor(actor) {
                        return Err(DENIED);
                    }
                    let grant = live(actor).ok_or(DENIED)?;
                    if !grant.matches(actor) || !grant.authority.is_owner() {
                        return Err(DENIED);
                    }
                    Ok(())
                };
                session
                    .process(request, max_external, |op, session| {
                        require_owner()?;
                        let reply = execute(op, session);
                        require_owner()?;
                        reply.ok_or(UNAVAILABLE)
                    })
                    .await
            }
        };
        Self::response(result)
    }

    fn response(result: Result<Vec<u8>, StatusCode>) -> Response<Body> {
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

fn check_command<B>(request: &Request<B>, allowed: &[&str]) -> Result<(), StatusCode> {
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
    if malformed || name != "Cmd" || !allowed.contains(&value.as_str()) || commands.next().is_some()
    {
        return Err(BAD);
    }
    Ok(())
}

impl Session<'_, '_> {
    async fn process<'a>(
        &mut self,
        mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        max_external: ExternalAudience,
        execute: impl FnOnce(settings::Operation<'_>, &mut Self) -> Result<Reply<'a>, StatusCode>,
    ) -> Result<Vec<u8>, StatusCode> {
        check_command(&request, &["Settings"])?;
        // Zero is never issued. Even a missing or ambiguous key must let
        // trusted telemetry trigger a wipe before polling the request body.
        let key = match header(&request, "x-ms-policykey")
            .and_then(|s| provision::parse_policy_key(s).ok())
        {
            Some(key) => key,
            None => provision::PolicyKey(0),
        };
        if let Err(error) = self.provisioner.verify(key, &self.evidence) {
            return self.policy_error(error);
        }
        let bytes = input::read_body(&mut request, settings::MAX_SETTINGS_BYTES)
            .await
            .map_err(|code| match code {
                413 => StatusCode::PAYLOAD_TOO_LARGE,
                _ => BAD,
            })?;
        let command = match settings::decode_request_with_policy(
            &bytes,
            self.provisioner,
            key,
            &self.evidence,
            max_external,
        ) {
            Ok(command) => command,
            Err(settings::Error::Provision(error)) => return self.policy_error(error),
            Err(settings::Error::ExternalReplyDenied) => return Err(DENIED),
            Err(settings::Error::TooLarge | settings::Error::ReplyTooLarge) => {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            Err(_) => return Err(BAD),
        };

        // Wire decoding validates the original audience and byte lengths
        // before conversion, including saved drafts in disabled slots.
        let reply = match command.operation() {
            settings::Operation::Set(set) => {
                if !valid_window(
                    set.duration,
                    jiff::Timestamp::now(),
                    set.state == settings::OofState::Scheduled,
                ) {
                    return Err(BAD);
                }
                let internal = clean_message(set.internal)?;
                let known = clean_message(set.external_known)?;
                let unknown = clean_message(set.external_unknown)?;
                execute(
                    settings::Operation::Set(settings::Set {
                        internal: plain_message(set.internal, internal.as_deref()),
                        external_known: plain_message(set.external_known, known.as_deref()),
                        external_unknown: plain_message(set.external_unknown, unknown.as_deref()),
                        ..set
                    }),
                    self,
                )
            }
            other => execute(other, self),
        }?;
        // Both encoders consume the verified request, recheck its original
        // key and reject a mismatched operation or representation.
        let encoded = match reply {
            Reply::Get(reply) => {
                if let Err(error) = self.provisioner.verify(key, &self.evidence) {
                    return self.policy_error(error);
                }
                validate_get(&reply, max_external)?;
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
            return Err(DENIED);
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
        eas_meeting_response::{InvitationState, MailCommand, MailEnvelope},
        eas_policy::{DevicePolicy, PinEvidence, ProvisionDoc, Software, Version, VersionRule},
        ews_oof_settings::{OofSettings, Reply as EwsReply},
    };
    use settings::{BodyType, GetResponse, OofState, Operation};
    use std::cell::Cell;

    type TestResult<T = ()> = Result<T, setjoin_http_wire::response::BoxError>;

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

    fn active() -> TestResult<provision::Provisioner<'static>> {
        let mut device = provision::Provisioner::new(POLICY).map_err(|_| "invalid policy")?;
        device
            .handle(provision::Request::RequestPolicy, &EVIDENCE)
            .map_err(|_| "policy offer failed")?;
        let ack = provision::Request::AckPolicy(
            provision::PolicyKey(1),
            provision::PolicyStatus::Applied,
        );
        assert_eq!(
            device.handle(ack, &EVIDENCE),
            Ok(provision::Response::Provisioned(provision::PolicyKey(2)))
        );
        Ok(device)
    }

    fn session<'a>(device: &'a mut provision::Provisioner<'static>) -> Session<'a, 'static> {
        Session {
            provisioner: device,
            evidence: EVIDENCE,
        }
    }

    fn post(bytes: impl Into<Bytes>) -> Request<Full<Bytes>> {
        let mut request = Request::new(Full::new(bytes.into()));
        *request.method_mut() = Method::POST;
        *request.uri_mut() = hyper::Uri::from_static(
            "/Microsoft-Server-ActiveSync?Cmd=Settings&User=ignored&DeviceId=ignored",
        );
        let headers = request.headers_mut();
        headers.insert("ms-asprotocolversion", HeaderValue::from_static("16.1"));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        headers.insert("x-ms-policykey", HeaderValue::from_static("2"));
        request
    }

    fn unread(called: &Cell<bool>) -> Request<impl hyper::body::Body<Data = Bytes> + Unpin + '_> {
        post(GET).map(|body| body.inspect_frame(move |_| called.set(true)))
    }

    fn unexpected(
        called: &Cell<bool>,
    ) -> impl FnOnce(Operation<'_>, &mut Session<'_, '_>) -> Option<Reply<'static>> + '_ {
        move |_, _| {
            called.set(true);
            None
        }
    }

    async fn check(response: Response<Body>, status: u16) -> TestResult<Bytes> {
        assert_eq!(response.status(), status);
        let (parts, body) = response.into_parts();
        assert_eq!(parts.headers[CACHE_CONTROL], "no-store");
        assert_eq!(parts.headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
        let bytes = body.collect().await?.to_bytes();
        if status == 200 {
            assert_eq!(parts.headers[CONTENT_TYPE], MEDIA_TYPE);
            assert!(!bytes.is_empty());
        } else {
            assert!(bytes.is_empty());
            assert!(!parts.headers.contains_key(CONTENT_TYPE));
        }
        Ok(bytes)
    }

    const OWNER: Owner = Owner {
        tenant_id: 1,
        user_id: 2,
        mailbox_id: 3,
    };
    const DELEGATE: Owner = Owner {
        user_id: 4,
        ..OWNER
    };
    const ANSWER: MeetingResponse<'static> = MeetingResponse {
        collection_id: "in",
        request_id: "invite",
        user_response: 1,
        proposed_start_ms: None,
        proposed_end_ms: None,
    };
    const PENDING: Invitation<'static> = Invitation {
        owner: OWNER,
        collection_id: "in",
        request_id: "invite",
        state: InvitationState::Pending,
    };

    fn grant(
        actor: Owner,
        authority: &MailboxAuthority,
        revoked: bool,
    ) -> Option<MailboxGrant<'_>> {
        Some(MailboxGrant {
            grantee: actor,
            owner_user_id: Some(ActorId::new(OWNER.user_id).ok()?),
            authority,
            revoked,
        })
    }

    fn owner_grant(actor: Owner) -> Option<MailboxGrant<'static>> {
        grant(actor, &MailboxAuthority::Owner, false)
    }

    impl EasOofSettingsAdapter {
        // Exercise the same scoped path for the device and codec fixtures.
        async fn handle<'a, 's, 'p>(
            &self,
            request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
            session: Option<Session<'s, 'p>>,
            execute: impl FnOnce(Operation<'_>, &mut Session<'s, 'p>) -> Option<Reply<'a>>,
        ) -> Response<Body> {
            self.handle_scoped(
                request,
                session,
                OWNER,
                ExternalAudience::None,
                owner_grant,
                execute,
            )
            .await
        }
    }

    #[test]
    fn meeting_requires_live_calendar_authority_and_exact_pending_copy() {
        use DelegatePermission::{FullAccess, ManageCalendar, Read, SendAs};
        let calendar = MailboxAuthority::Delegated([ManageCalendar].into());
        let run = |actor, authority: &MailboxAuthority, revoked, stored: Invitation<'static>| {
            let executed = Cell::new(false);
            let result = execute_command(
                actor,
                Command::MeetingResponse(ANSWER),
                |who| grant(who, authority, revoked),
                |owner, answer| {
                    assert_eq!((owner, answer), (OWNER, ANSWER));
                    Some(stored)
                },
                |owner, _| {
                    assert_eq!(owner, OWNER);
                    executed.set(true);
                    Some(CommandReply::MeetingResponse {
                        calendar_id: Some("event"),
                    })
                },
            );
            assert_eq!(result.is_some(), executed.get());
            executed.get()
        };
        assert!(run(OWNER, &MailboxAuthority::Owner, false, PENDING));
        assert!(run(DELEGATE, &calendar, false, PENDING));
        assert!(!run(DELEGATE, &calendar, true, PENDING));
        assert!(!run(DELEGATE, &MailboxAuthority::Owner, false, PENDING));
        assert!(!run(OWNER, &calendar, false, PENDING));
        for right in [Read, SendAs, FullAccess] {
            assert!(!run(
                DELEGATE,
                &MailboxAuthority::Delegated([right].into()),
                false,
                PENDING
            ));
        }
        for stored in [
            Invitation {
                owner: Owner {
                    tenant_id: 8,
                    ..OWNER
                },
                ..PENDING
            },
            Invitation {
                owner: Owner {
                    mailbox_id: 8,
                    ..OWNER
                },
                ..PENDING
            },
            Invitation {
                request_id: "other",
                ..PENDING
            },
            Invitation {
                state: InvitationState::Cancelled,
                ..PENDING
            },
        ] {
            assert!(!run(DELEGATE, &calendar, false, stored));
        }
    }

    #[test]
    fn ownerless_mailbox_has_no_attendee_copy_to_resolve() {
        let calendar = MailboxAuthority::Delegated([DelegatePermission::ManageCalendar].into());
        let result = execute_command(
            DELEGATE,
            Command::MeetingResponse(ANSWER),
            |grantee| {
                Some(MailboxGrant {
                    grantee,
                    owner_user_id: None,
                    authority: &calendar,
                    revoked: false,
                })
            },
            |_, _| unreachable!(),
            |_, _| unreachable!(),
        );
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn meeting_wbxml_rechecks_delegation_before_dispatch() -> TestResult {
        use setjoin_http_wire::{eas_folder_sync::Folder, eas_sync::SyncKey};
        const MEET: &[u8] = b"\x03\x01\x6a\0\0\x08\x47\x49\x4c\x031\0\x01\
            \x46\x03in\0\x01\x48\x03invite\0\x01\x01\x01";
        let mut device = active()?;
        let authority = MailboxAuthority::Delegated([DelegatePermission::ManageCalendar].into());
        let mut writes = 0;
        for (revoked, revoke_on_lookup, status) in
            [(false, false, 200), (false, true, 403), (true, false, 403)]
        {
            let revoked = Cell::new(revoked);
            let mut request = post(MEET);
            *request.uri_mut() = hyper::Uri::from_static("/?Cmd=MeetingResponse&User=ignored");
            let session = command::Session {
                provisioner: &mut device,
                evidence: EVIDENCE,
                folder_key: SyncKey(7),
                folders: &[Folder {
                    server_id: "in",
                    parent_id: "0",
                    display_name: "Inbox",
                    folder_type: 2,
                }],
                gal_scope: None,
            };
            let reply = ON
                .handle_command(
                    request,
                    Some((DELEGATE, session)),
                    |who| grant(who, &authority, revoked.get()),
                    |_, _| {
                        revoked.set(revoke_on_lookup);
                        Some(PENDING)
                    },
                    |_, op| {
                        assert!(matches!(op, Command::MeetingResponse(answer) if answer == ANSWER));
                        writes += 1;
                        Some(CommandReply::MeetingResponse {
                            calendar_id: Some("event"),
                        })
                    },
                )
                .await;
            assert_eq!(reply.status(), status);
            let bytes = reply.into_body().collect().await?.to_bytes();
            assert_eq!(bytes.is_empty(), revoked.get());
        }
        assert_eq!(writes, 1);
        Ok(())
    }

    #[test]
    fn shared_send_rechecks_send_as_even_for_the_same_client_id() -> TestResult {
        let mail = MailEnvelope {
            command: MailCommand::SendMail,
            client_id: "send-1",
            save_in_sent_items: false,
            replace_mime: false,
            source: None,
            mime: b"To: a@example.org\r\nSubject: Test\r\n\r\nbody",
        };
        let client_id = mail.validate().map_err(|_| "invalid mail fixture")?;
        let sent = Cell::new(0);
        use DelegatePermission::{ManageCalendar, SendAs, SendOnBehalf};
        for (right, revoked, allowed) in [
            (SendAs, false, true),
            (SendAs, true, false),
            (DelegatePermission::FullAccess, false, false),
            (ManageCalendar, false, false),
            (SendOnBehalf, false, false),
        ] {
            let authority = MailboxAuthority::Delegated([right].into());
            let reply = execute_command(
                DELEGATE,
                Command::SendMail {
                    client_id,
                    save_in_sent_items: false,
                    mime: mail.mime,
                },
                |actor| grant(actor, &authority, revoked),
                |_, _| None,
                |actor, _| {
                    assert_eq!(actor, DELEGATE);
                    sent.set(sent.get() + 1);
                    Some(CommandReply::Sent)
                },
            );
            assert_eq!(matches!(reply, Some(CommandReply::Sent)), allowed);
        }
        assert_eq!(sent.get(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn send_mail_wbxml_preserves_the_delegate_for_an_ownerless_mailbox() -> TestResult {
        use DelegatePermission::{FullAccess, SendAs};
        const MIME: &[u8] = b"To: a@example.org\r\n\r\nthanks";
        let body = [
            &b"\x03\x01\x6a\0\0\x15\x45\x51\x03send-1\0\x01"[..],
            &[0x50, 0xc3, u8::try_from(MIME.len())?],
            MIME,
            b"\x01\x01",
        ]
        .concat();
        let mut device = active()?;
        for (right, revoked, status) in [
            (SendAs, false, 200),
            (FullAccess, false, 403),
            (SendAs, true, 403),
        ] {
            let mut request = post(body.clone());
            *request.uri_mut() = hyper::Uri::from_static("/?Cmd=SendMail&User=ignored");
            let session = command::Session {
                provisioner: &mut device,
                evidence: EVIDENCE,
                folder_key: setjoin_http_wire::eas_sync::SyncKey(7),
                folders: &[],
                gal_scope: None,
            };
            let authority = MailboxAuthority::Delegated([right].into());
            let mut sent = false;
            let response = ON
                .handle_command(
                    request,
                    Some((DELEGATE, session)),
                    |grantee| {
                        assert_eq!(grantee, DELEGATE);
                        Some(MailboxGrant {
                            grantee,
                            owner_user_id: None,
                            authority: &authority,
                            revoked,
                        })
                    },
                    |_, _| unreachable!(),
                    |actor, op| {
                        assert_eq!(actor, DELEGATE);
                        let Command::SendMail {
                            client_id, mime, ..
                        } = op
                        else {
                            return None;
                        };
                        assert_eq!((client_id.as_str(), mime), ("send-1", MIME));
                        sent = true;
                        Some(CommandReply::Sent)
                    },
                )
                .await;
            assert_eq!(response.status(), status);
            assert!(response.into_body().collect().await?.to_bytes().is_empty());
            assert_eq!(sent, status == 200);
        }
        Ok(())
    }

    #[test]
    fn scheduled_window_is_utc_half_open_and_bounded_to_the_nanosecond() -> TestResult {
        let now = input::time::parse_time("2028-01-01T00:00:00Z").map_err(|_| "invalid clock")?;
        let accepts = |start: &str, end: &str| {
            valid_window(Some(settings::Duration { start, end }), now, true)
        };
        let start = "2028-01-01T00:00:00Z";
        assert!(accepts(start, "2029-01-01T00:00:00Z"));
        assert!(accepts(start, "2028-01-01T00:00:00.000000001Z"));
        assert!(!accepts(start, "2029-01-01T00:00:00.000000001Z"));
        assert!(!accepts(start, "2028-01-01T00:00:00.000Z"));
        assert!(!accepts(start, "2028-01-01T01:00:00+00:00"));
        assert!(!accepts("2027-12-31T23:59:59Z", start));
        assert!(!accepts("2027-12-31T23:59:59Z", "2029-01-01T00:00:00Z"));
        assert!(!valid_window(None, now, true));
        Ok(())
    }

    #[tokio::test]
    async fn settings_requires_a_live_matching_owner_before_execution() -> TestResult {
        let mut device = active()?;
        let delegated = MailboxAuthority::Delegated([DelegatePermission::FullAccess].into());
        let called = Cell::new(false);
        let foreign_tenant = Owner {
            tenant_id: 8,
            ..OWNER
        };
        let foreign_mailbox = Owner {
            mailbox_id: 8,
            ..OWNER
        };
        let invalid = Owner {
            tenant_id: 0,
            ..OWNER
        };
        for (actor, mut evidence) in [
            (OWNER, None),
            (invalid, owner_grant(invalid)),
            (OWNER, grant(OWNER, &MailboxAuthority::Owner, true)),
            (OWNER, owner_grant(foreign_tenant)),
            (OWNER, owner_grant(foreign_mailbox)),
            (DELEGATE, owner_grant(DELEGATE)),
            (DELEGATE, grant(DELEGATE, &delegated, false)),
        ] {
            let response = ON
                .handle_scoped(
                    post(SET),
                    Some(session(&mut device)),
                    actor,
                    ExternalAudience::None,
                    |_| evidence.take(),
                    unexpected(&called),
                )
                .await;
            check(response, 403).await?;
        }
        assert!(!called.get());
        Ok(())
    }

    #[tokio::test]
    async fn settings_revocation_withholds_get_and_set_even_on_store_failure() -> TestResult {
        let mut device = active()?;
        for (request, result) in [
            (GET, Some(Reply::Get(GetResponse::Text(STORED)))),
            (SET, Some(Reply::SetCommitted)),
            (SET, None),
        ] {
            let revoked = Cell::new(false);
            let response = ON
                .handle_scoped(
                    post(request),
                    Some(session(&mut device)),
                    OWNER,
                    ExternalAudience::None,
                    |actor| {
                        assert_eq!(actor, OWNER);
                        grant(actor, &MailboxAuthority::Owner, revoked.get())
                    },
                    |_, _| {
                        revoked.set(true);
                        result
                    },
                )
                .await;
            check(response, 403).await?;
            assert!(revoked.get());
        }
        Ok(())
    }

    #[tokio::test]
    async fn settings_uses_the_tenant_external_audience_ceiling() -> TestResult {
        const KNOWN: &[u8] = b"\x03\x01\x6a\0\0\x12\x45\x49\x48\x4a\x031\0\x01\
            \x4d\x0e\x51\x031\0\x01\x52\x03staff\0\x01\x53\x03TEXT\0\x01\x01\
            \x4d\x0f\x51\x031\0\x01\x52\x03away\0\x01\x53\x03TEXT\0\x01\x01\x01\x01\x01";
        let mut device = active()?;
        for (ceiling, status) in [
            (ExternalAudience::None, 403),
            (ExternalAudience::Known, 200),
            (ExternalAudience::All, 200),
        ] {
            let mut committed = false;
            let response = ON
                .handle_scoped(
                    post(KNOWN),
                    Some(session(&mut device)),
                    OWNER,
                    ceiling,
                    owner_grant,
                    |op, _| {
                        let Operation::Set(set) = op else { return None };
                        assert_eq!(set.external_audience(), Ok(ExternalAudience::Known));
                        committed = true;
                        Some(Reply::SetCommitted)
                    },
                )
                .await;
            check(response, status).await?;
            assert_eq!(committed, status == 200);
        }
        let stored = OofSettings {
            external_audience: ExternalAudience::All,
            external_reply: STORED.internal_reply,
            ..STORED
        };
        let response = ON
            .handle_scoped(
                post(GET),
                Some(session(&mut device)),
                OWNER,
                ExternalAudience::Known,
                owner_grant,
                |_, _| Some(Reply::Get(GetResponse::Text(stored))),
            )
            .await;
        check(response, 403).await?;
        Ok(())
    }

    fn set_body(text: &str, kind: &str) -> Vec<u8> {
        [
            b"\x03\x01\x6a\0\0\x12\x45\x49\x48\x4a\x031\0\x01\x4d\x0e\x51\x031\0\x01\x52\x03"
                .as_slice(),
            text.as_bytes(),
            b"\0\x01\x53\x03",
            kind.as_bytes(),
            b"\0\x01\x01\x01\x01\x01",
        ]
        .concat()
    }

    #[tokio::test]
    async fn set_bounds_utf8_and_converts_only_safe_html_before_commit() -> TestResult {
        let mut device = active()?;
        let limit = "é".repeat(settings::MAX_REPLY_BYTES / 2);
        for (text, kind, expected) in [
            ("<b>Away</b><br>A &amp; B", "HTML", "Away\nA & B"),
            (limit.as_str(), "TEXT", limit.as_str()),
        ] {
            let result = ON
                .handle(
                    post(set_body(text, kind)),
                    Some(session(&mut device)),
                    |op, _| {
                        let Operation::Set(set) = op else { return None };
                        assert_eq!(set.internal?.reply, Some(settings::Reply::Text(expected)));
                        Some(Reply::SetCommitted)
                    },
                )
                .await;
            assert_eq!(check(result, 200).await?, SET_OK);
        }
        let called = Cell::new(false);
        let over = format!("{limit}a");
        for (text, kind, status) in [
            (over.as_str(), "TEXT", 413),
            ("<script>alert(1)</script>", "HTML", 400),
            ("<b onclick='x'>hi</b>", "HTML", 400),
            ("<b></b>", "HTML", 400),
            ("away\u{202e}", "TEXT", 400),
        ] {
            let result = ON
                .handle(
                    post(set_body(text, kind)),
                    Some(session(&mut device)),
                    unexpected(&called),
                )
                .await;
            check(result, status).await?;
        }
        assert!(!called.get());
        let stored = OofSettings {
            internal_reply: Some(EwsReply {
                language: None,
                message: "<img src=x>",
            }),
            ..STORED
        };
        let result = ON
            .handle(post(HTML), Some(session(&mut device)), |_, _| {
                Some(Reply::Get(GetResponse::SanitizedHtml(stored)))
            })
            .await;
        check(result, 503).await?;
        Ok(())
    }

    #[tokio::test]
    async fn disabled_then_authentication_then_method_and_media_before_policy() -> TestResult {
        let called = Cell::new(false);
        let invalid = || {
            let mut request = unread(&called);
            request.headers_mut().remove(CONTENT_TYPE);
            request
        };
        let off = EasOofSettingsAdapter::default();
        check(off.handle(invalid(), None, unexpected(&called)).await, 404).await?;
        let response = ON.handle(invalid(), None, unexpected(&called)).await;
        assert!(response.headers().contains_key(WWW_AUTHENTICATE));
        check(response, 401).await?;

        let mut device = active()?;
        let mut get = unread(&called);
        *get.method_mut() = Method::GET;
        let response = ON
            .handle(get, Some(session(&mut device)), unexpected(&called))
            .await;
        assert_eq!(response.headers()[ALLOW], "POST");
        check(response, 405).await?;

        let mut duplicate = unread(&called);
        duplicate
            .headers_mut()
            .append(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        let mut encoded = unread(&called);
        encoded
            .headers_mut()
            .insert(CONTENT_ENCODING, HeaderValue::from_static("identity"));
        for request in [invalid(), duplicate, encoded] {
            let mut context = session(&mut device);
            context.evidence.failed_attempts = Some(POLICY.provision.max_failed_attempts);
            check(
                ON.handle(request, Some(context), unexpected(&called)).await,
                415,
            )
            .await?;
            assert_eq!(device.state(), provision::State::Active);
        }
        assert!(!called.get());
        Ok(())
    }

    #[tokio::test]
    async fn requires_unambiguous_settings_command_and_version() -> TestResult {
        let called = Cell::new(false);
        let mut device = active()?;
        for query in [
            "Cmd=Provision",
            "cmd=Settings",
            "Cmd=Settings&%43md=Settings",
            "Cmd=Settings&bad=%zz",
        ] {
            let mut request = unread(&called);
            *request.uri_mut() = format!("/?{query}").parse()?;
            check(
                ON.handle(request, Some(session(&mut device)), unexpected(&called))
                    .await,
                400,
            )
            .await?;
        }
        let mut request = unread(&called);
        *request.uri_mut() = format!("/?Cmd=Settings&x={}", "x".repeat(MAX_QUERY_BYTES)).parse()?;
        check(
            ON.handle(request, Some(session(&mut device)), unexpected(&called))
                .await,
            414,
        )
        .await?;
        let mut request = unread(&called);
        request
            .headers_mut()
            .append("ms-asprotocolversion", HeaderValue::from_static("16.1"));
        check(
            ON.handle(request, Some(session(&mut device)), unexpected(&called))
                .await,
            400,
        )
        .await?;
        assert!(!called.get());
        Ok(())
    }

    #[tokio::test]
    async fn only_one_canonical_final_key_admits_body_reads() -> TestResult {
        let called = Cell::new(false);
        let mut device = active()?;
        for keys in [
            &[][..],
            &["0"],
            &["1"],
            &["3"],
            &["02"],
            &["2,2"],
            &["2", "2"],
        ] {
            let mut request = unread(&called);
            request.headers_mut().remove("x-ms-policykey");
            for key in keys {
                request
                    .headers_mut()
                    .append("x-ms-policykey", HeaderValue::from_static(key));
            }
            check(
                ON.handle(request, Some(session(&mut device)), unexpected(&called))
                    .await,
                403,
            )
            .await?;
        }
        let mut context = session(&mut device);
        context.evidence.encrypted = None;
        check(
            ON.handle(unread(&called), Some(context), unexpected(&called))
                .await,
            403,
        )
        .await?;
        assert_eq!(device.state(), provision::State::Denied);
        assert!(!called.get());
        Ok(())
    }

    #[tokio::test]
    async fn wipe_preempts_missing_key_and_settings_cannot_ack_it() -> TestResult {
        let called = Cell::new(false);
        let mut device = active()?;
        let mut context = session(&mut device);
        context.evidence.failed_attempts = Some(POLICY.provision.max_failed_attempts);
        let mut request = unread(&called);
        request.headers_mut().remove("x-ms-policykey");
        let response = ON.handle(request, Some(context), unexpected(&called)).await;
        assert_eq!(
            provision::Response::decode(&check(response, 200).await?),
            Ok(provision::Response::RemoteWipe)
        );
        let ack = provision::Request::AckRemoteWipe { success: true };
        let response = ON
            .handle(
                post(ack.encode().map_err(|_| "wipe ack encoding failed")?),
                Some(session(&mut device)),
                unexpected(&called),
            )
            .await;
        assert_eq!(
            provision::Response::decode(&check(response, 200).await?),
            Ok(provision::Response::RemoteWipe)
        );
        assert_eq!(device.state(), provision::State::WipePending);
        assert_eq!(
            device.handle(ack, &EVIDENCE),
            Ok(provision::Response::WipeAcked)
        );
        check(
            ON.handle(
                unread(&called),
                Some(session(&mut device)),
                unexpected(&called),
            )
            .await,
            403,
        )
        .await?;
        assert!(!called.get());
        Ok(())
    }

    #[tokio::test]
    async fn rejects_malformed_trailing_and_oversize_wbxml_without_dispatch() -> TestResult {
        let called = Cell::new(false);
        let mut device = active()?;
        for (bytes, status) in [
            (Vec::new(), 400),
            ([GET, &[1]].concat(), 400),
            (vec![0; settings::MAX_SETTINGS_BYTES], 400),
            (vec![0; settings::MAX_SETTINGS_BYTES + 1], 413),
        ] {
            check(
                ON.handle(post(bytes), Some(session(&mut device)), unexpected(&called))
                    .await,
                status,
            )
            .await?;
        }
        assert!(!called.get());
        Ok(())
    }

    #[tokio::test]
    async fn get_binds_representation_and_committed_set_returns_only_status() -> TestResult {
        let mut device = active()?;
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
            let body = check(response, 200).await?;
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
        assert_eq!(check(response, 200).await?, SET_OK);
        Ok(())
    }

    #[tokio::test]
    async fn missing_mismatched_or_invalid_results_fail_closed() -> TestResult {
        let mut device = active()?;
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
            .await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn rechecks_original_key_and_live_evidence_before_get_or_set_success() -> TestResult {
        let mut device = active()?;
        let response = ON
            .handle(post(GET), Some(session(&mut device)), |_, context| {
                context
                    .provisioner
                    .handle(provision::Request::RequestPolicy, &context.evidence)
                    .ok()?;
                Some(Reply::Get(GetResponse::Text(STORED)))
            })
            .await;
        check(response, 403).await?;
        assert_eq!(device.state(), provision::State::TempPolicyKey);

        let mut device = active()?;
        let response = ON
            .handle(post(SET), Some(session(&mut device)), |_, context| {
                context.evidence.encrypted = Some(false);
                Some(Reply::SetCommitted)
            })
            .await;
        check(response, 403).await?;
        assert_eq!(device.state(), provision::State::Denied);

        let mut device = active()?;
        let response = ON
            .handle(post(GET), Some(session(&mut device)), |_, context| {
                context.provisioner.request_wipe();
                Some(Reply::Get(GetResponse::Text(STORED)))
            })
            .await;
        assert_eq!(
            provision::Response::decode(&check(response, 200).await?),
            Ok(provision::Response::RemoteWipe)
        );
        assert_eq!(device.state(), provision::State::WipePending);
        Ok(())
    }
}
