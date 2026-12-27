//! Unmounted adapter for a single unframed RopSubmitMessage. The host owns
//! Execute framing and the authenticated session's open-message table.
#![forbid(unsafe_code)]

use crate::Body;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{header, header::HeaderValue, HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::principals::{DelegatePermission, MailboxAuthority, MailboxPrincipal};
use setjoin_http_wire::{
    input::read_body,
    mapi_http,
    mapi_nspi::SessionContext,
    mapi_submit_message::{self, Error, Message, SubmitContext, SubmitPlan, ROP_SUBMIT_MESSAGE},
};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Mutex};

const REQUEST_BYTES: usize = 4;
const MAX_RECEIPTS: usize = 4096;

/// Share one instance across sessions. This bounded Stage A ledger fails
/// closed when full. Durable deduplication belongs in the commit transaction.
#[derive(Default)]
pub struct MapiSubmitMessageAdapter {
    pub enabled: bool,
    receipts: Receipts,
}

/// Both inputs must come from the same verified transport session.
pub struct Admission<'a> {
    pub principal: &'a MailboxPrincipal,
    pub directory: SessionContext<'a>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SubmissionScope {
    pub tenant_id: i64,
    pub actor_id: i64,
    pub mailbox_id: i64,
}

/// Issued once for the staged message and retained across handle changes
/// and retries. Never derive either field from client correlation headers.
#[derive(Clone, Copy)]
pub struct IdempotencyKey {
    pub id: [u8; 16],
    pub scope: SubmissionScope,
}

/// Server-side snapshot for the requested logon and handle slot.
pub struct ResolvedMessage<'a> {
    pub message: Message<'a>,
    pub context: SubmitContext<'a>,
    pub key: IdempotencyKey,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DispatchError {
    Forbidden,
    Unavailable,
    SqlNotMounted,
}

impl From<DispatchError> for StatusCode {
    fn from(error: DispatchError) -> Self {
        match error {
            DispatchError::Forbidden => Self::FORBIDDEN,
            DispatchError::Unavailable => Self::SERVICE_UNAVAILABLE,
            DispatchError::SqlNotMounted => Self::NOT_IMPLEMENTED,
        }
    }
}

impl MapiSubmitMessageAdapter {
    /// Stage A has no SQL executor. Never acknowledge preflight as delivery.
    pub async fn handle<'a>(
        &self,
        request: Request<Body>,
        admission: Option<Admission<'_>>,
        resolve: impl AsyncFnOnce(
            &MailboxPrincipal,
            u8,
            u8,
        ) -> Result<ResolvedMessage<'a>, DispatchError>,
    ) -> Response<Body> {
        self.handle_with_submit(request, admission, resolve, async |_, resolved, plan| {
            unmounted_sql(resolved, plan).await
        })
        .await
    }

    /// Supply the verified principal for the represented mailbox. Resolve the
    /// message, live grants and policy under the same session lock. Submit
    /// must atomically claim the scoped key and recheck authority at commit
    /// and on later delivery. Unavailable includes unknown commit outcomes.
    /// Only a confirmed reducer commit may return Ok(()).
    pub async fn handle_with_submit<'a>(
        &self,
        request: Request<Body>,
        admission: Option<Admission<'_>>,
        resolve: impl AsyncFnOnce(
            &MailboxPrincipal,
            u8,
            u8,
        ) -> Result<ResolvedMessage<'a>, DispatchError>,
        submit: impl AsyncFnOnce(
            &MailboxPrincipal,
            ResolvedMessage<'a>,
            SubmitPlan,
        ) -> Result<(), DispatchError>,
    ) -> Response<Body> {
        if !self.enabled {
            return response(Err(StatusCode::NOT_FOUND));
        }
        let Some(Admission {
            principal,
            directory,
        }) = admission
        else {
            return response(Err(StatusCode::UNAUTHORIZED));
        };
        let result = authenticated(
            request,
            SubmissionScope {
                tenant_id: directory.tenant_id(),
                actor_id: principal.actor().get(),
                mailbox_id: principal.mailbox().get(),
            },
            principal.authority(),
            &self.receipts,
            async move |logon, index| resolve(principal, logon, index).await,
            async move |resolved, plan| submit(principal, resolved, plan).await,
        )
        .await;
        response(result)
    }
}

async fn unmounted_sql(_: ResolvedMessage<'_>, _: SubmitPlan) -> Result<(), DispatchError> {
    Err(DispatchError::SqlNotMounted)
}

struct Receipt {
    scope: SubmissionScope,
    fingerprint: [u8; 32],
    confirmed: bool,
}

#[derive(Default)]
struct Receipts(Mutex<HashMap<[u8; 16], Receipt>>);

impl Receipts {
    async fn dispatch<'a>(
        &self,
        resolved: ResolvedMessage<'a>,
        plan: SubmitPlan,
        submit: impl AsyncFnOnce(ResolvedMessage<'a>, SubmitPlan) -> Result<(), DispatchError>,
    ) -> Result<(), StatusCode> {
        let key = resolved.key;
        let fingerprint = verify_stage(&resolved.message, &plan).map_err(refusal)?;
        {
            let mut entries = self.0.lock().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            if let Some(previous) = entries.get(&key.id) {
                if previous.scope != key.scope {
                    return Err(StatusCode::FORBIDDEN);
                }
                if previous.fingerprint != fingerprint {
                    return Err(StatusCode::CONFLICT);
                }
                return if previous.confirmed {
                    Ok(())
                } else {
                    Err(StatusCode::SERVICE_UNAVAILABLE)
                };
            }
            if entries.len() >= MAX_RECEIPTS || entries.try_reserve(1).is_err() {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            entries.insert(
                key.id,
                Receipt {
                    scope: key.scope,
                    fingerprint,
                    confirmed: false,
                },
            );
        }
        // A cancelled future or unknown commit leaves the reservation intact.
        let result = submit(resolved, plan).await;
        let mut entries = self.0.lock().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        match result {
            Ok(()) => {
                let receipt = entries
                    .get_mut(&key.id)
                    .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                receipt.confirmed = true;
                Ok(())
            }
            Err(DispatchError::Unavailable) => Err(StatusCode::SERVICE_UNAVAILABLE),
            Err(error @ (DispatchError::Forbidden | DispatchError::SqlNotMounted)) => {
                entries.remove(&key.id);
                Err(error.into())
            }
        }
    }
}

/// Wire preflight bounds every slice first. Prefix variable fields with
/// lengths to distinguish recipient lists and attachment boundaries.
fn verify_stage(message: &Message<'_>, plan: &SubmitPlan) -> Result<[u8; 32], Error> {
    fn field(hash: &mut Sha256, bytes: &[u8]) {
        hash.update(bytes.len().to_le_bytes());
        hash.update(bytes);
    }

    let mut hash = Sha256::new();
    hash.update([plan.mode as u8, plan.sensitivity as u8]);
    hash.update(
        plan.deferred_send_time_utc
            .unwrap_or_default()
            .to_le_bytes(),
    );
    field(&mut hash, message.from.as_bytes());
    field(&mut hash, message.sender.unwrap_or_default().as_bytes());
    for list in [message.to, message.cc, message.bcc] {
        hash.update(list.len().to_le_bytes());
        for address in list {
            field(&mut hash, address.as_bytes());
        }
    }
    field(&mut hash, message.non_attachment_content);
    for file in message.attachments {
        let digest: [u8; 32] = Sha256::digest(file.content).into();
        if digest != file.sha256 {
            return Err(Error::DigestMismatch);
        }
        field(&mut hash, file.filename.as_bytes());
        hash.update(digest);
    }
    Ok(hash.finalize().into())
}

fn check_headers(headers: &HeaderMap) -> Result<(), StatusCode> {
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    if headers.contains_key(header::CONTENT_ENCODING)
        || !types.next().is_some_and(|value| {
            value.len() <= 256
                && value
                    .as_bytes()
                    .trim_ascii()
                    .eq_ignore_ascii_case(mapi_http::CONTENT_TYPE.as_bytes())
        })
        || types.next().is_some()
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if headers.len() > mapi_http::MAX_HEADERS {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    if headers.contains_key(header::TRANSFER_ENCODING) || headers.contains_key(header::TRAILER) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    if let Some(value) = lengths.next() {
        if lengths.next().is_some()
            || value.len() > 20
            || !value.as_bytes().iter().all(u8::is_ascii_digit)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let length = value
            .to_str()
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or(StatusCode::BAD_REQUEST)?;
        if length > REQUEST_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if length != REQUEST_BYTES {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    Ok(())
}

async fn authenticated<'a>(
    mut request: Request<Body>,
    scope: SubmissionScope,
    authority: &MailboxAuthority,
    receipts: &Receipts,
    resolve: impl AsyncFnOnce(u8, u8) -> Result<ResolvedMessage<'a>, DispatchError>,
    submit: impl AsyncFnOnce(ResolvedMessage<'a>, SubmitPlan) -> Result<(), DispatchError>,
) -> Result<u8, StatusCode> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    check_headers(request.headers())?;
    let bytes = read_body(&mut request, REQUEST_BYTES)
        .await
        .map_err(|code| match code {
            413 => StatusCode::PAYLOAD_TOO_LARGE,
            _ => StatusCode::BAD_REQUEST,
        })?;
    let &[ROP_SUBMIT_MESSAGE, logon, index, 0] = bytes.as_slice() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    // FullAccess alone must not allow probing the session's message handles.
    let (send_as, send_on_behalf) = match authority {
        MailboxAuthority::Owner => (false, false),
        MailboxAuthority::Delegated(grants) => (
            grants.contains(&DelegatePermission::SendAs),
            grants.contains(&DelegatePermission::SendOnBehalf),
        ),
    };
    if !authority.is_owner() && !send_as && !send_on_behalf {
        return Err(StatusCode::FORBIDDEN);
    }
    let mut resolved = resolve(logon, index).await?;
    let context = &mut resolved.context;
    if scope.tenant_id <= 0
        || scope.actor_id <= 0
        || scope.mailbox_id != resolved.message.represented_mailbox_id
        || resolved.key.scope != scope
        || resolved.key.id == [0; 16]
        || authority.is_owner() != (context.sender_mailbox_id == scope.mailbox_id)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    // The general submit and send-as gates admit FullAccess. Intersect the
    // exact delegation bits with the live grant before wire validation.
    context.rights.send_as &= send_as;
    context.rights.send_on_behalf &= send_on_behalf;
    let plan = mapi_submit_message::validate_submit_message(&bytes, &resolved.message, context)
        .map_err(refusal)?;
    receipts.dispatch(resolved, plan, submit).await?;
    Ok(index)
}

fn refusal(error: Error) -> StatusCode {
    match error {
        Error::WrongHandle
        | Error::InvalidMailbox
        | Error::WrongMailbox
        | Error::SendAsDenied
        | Error::SendOnBehalfDenied
        | Error::WrongOriginator
        | Error::SensitivityTooLow
        | Error::EncryptionRequired => StatusCode::FORBIDDEN,
        Error::InvalidClock => StatusCode::SERVICE_UNAVAILABLE,
        Error::TooManyAttachments | Error::AttachmentTooLarge | Error::MessageTooLarge => {
            StatusCode::PAYLOAD_TOO_LARGE
        }
        Error::InvalidRequest
        | Error::UnsupportedSubmitFlags
        | Error::InvalidOriginator
        | Error::InvalidFilename
        | Error::DigestMismatch
        | Error::NoRecipients
        | Error::TooManyRecipients
        | Error::InvalidRecipient
        | Error::InvalidDeferredSendTime
        | Error::NotInFuture
        | Error::DelayTooLong
        | Error::InvalidSensitivity => StatusCode::BAD_REQUEST,
    }
}

fn response(result: Result<u8, StatusCode>) -> Response<Body> {
    let (status, body) = match result {
        // RopId, InputHandleIndex and a zero little-endian ReturnValue.
        Ok(index) => (
            StatusCode::OK,
            Bytes::copy_from_slice(&[ROP_SUBMIT_MESSAGE, index, 0, 0, 0, 0]),
        ),
        Err(status) => (status, Bytes::new()),
    };
    let mut reply = Response::new(Full::new(body).map_err(|never| match never {}).boxed());
    *reply.status_mut() = status;
    let headers = reply.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if status == StatusCode::OK {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(mapi_http::CONTENT_TYPE),
        );
        headers.insert("x-responsecode", HeaderValue::from_static("0"));
    } else if status != StatusCode::NOT_FOUND {
        headers.insert("x-responsecode", HeaderValue::from_static("1"));
    }
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        );
    } else if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(header::ALLOW, HeaderValue::from_static("POST"));
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use mapi_submit_message::{
        MailboxRights, SendMode, Sensitivity, SentCopyPolicy, StagedAttachment, SubmitPolicy,
        MAX_ATTACHMENTS,
    };
    use DelegatePermission::{FullAccess, SendAs, SendOnBehalf};

    const ROP: &[u8] = &[0x32, 7, 2, 0];
    const SCOPE: SubmissionScope = SubmissionScope {
        tenant_id: 1,
        actor_id: 7,
        mailbox_id: 22,
    };
    const OTHER_SCOPES: [SubmissionScope; 3] = [
        SubmissionScope {
            tenant_id: 2,
            ..SCOPE
        },
        SubmissionScope {
            actor_id: 8,
            ..SCOPE
        },
        SubmissionScope {
            mailbox_id: 23,
            ..SCOPE
        },
    ];
    const SHARED: &str = "shared@example.test";
    const ACTOR: &str = "actor@example.test";

    fn post(bytes: &'static [u8]) -> Request<Body> {
        Request::post("/")
            .header(header::CONTENT_TYPE, "Application/MAPI-HTTP")
            .body(
                Full::new(Bytes::from_static(bytes))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap()
    }

    fn snapshot<'a>(mode: SendMode) -> ResolvedMessage<'a> {
        ResolvedMessage {
            key: IdempotencyKey {
                id: [1; 16],
                scope: SCOPE,
            },
            message: Message {
                represented_mailbox_id: 22,
                mode,
                from: SHARED,
                sender: (mode == SendMode::SendOnBehalf).then_some(ACTOR),
                to: &["recipient@example.test"],
                cc: &[],
                bcc: &[],
                non_attachment_content: b"body",
                attachments: &[],
                deferred_send_time: None,
                sensitivity: None,
            },
            context: SubmitContext {
                logon_id: 7,
                input_handle_index: 2,
                sender_mailbox_id: if mode == SendMode::Owner { 22 } else { 11 },
                actor_address: if mode == SendMode::Owner {
                    SHARED
                } else {
                    ACTOR
                },
                represented_address: SHARED,
                rights: MailboxRights {
                    mailbox_id: 22,
                    full_access: true,
                    send_as: true,
                    send_on_behalf: true,
                },
                policy: SubmitPolicy {
                    max_recipients: 1,
                    max_delay_seconds: 0,
                    minimum_sensitivity: Sensitivity::Normal,
                    encrypt_from: None,
                    sent_copy: SentCopyPolicy::Both,
                },
                now_utc_filetime: 134_000_000_000_000_000,
                encryption_verified: false,
            },
        }
    }

    async fn refused(reply: Response<Body>, status: u16) {
        assert_eq!(reply.status(), status);
        let headers = reply.headers();
        assert_eq!(headers[header::CACHE_CONTROL], "private, no-store");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(
            headers.contains_key(header::WWW_AUTHENTICATE),
            status == 401
        );
        assert!(!headers.contains_key(header::CONTENT_TYPE));
        if status == 404 {
            assert!(!headers.contains_key("x-responsecode"));
        } else {
            assert_eq!(headers["x-responsecode"], "1");
        }
        assert!(reply
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    #[tokio::test]
    async fn admission_precedes_headers_and_body() {
        for (adapter, status) in [
            (MapiSubmitMessageAdapter::default(), 404),
            (
                MapiSubmitMessageAdapter {
                    enabled: true,
                    ..Default::default()
                },
                401,
            ),
        ] {
            let mut request = post(&[0; 5]);
            request.headers_mut().remove(header::CONTENT_TYPE);
            request
                .headers_mut()
                .insert("x-user-id", HeaderValue::from_static("22"));
            let reply = adapter
                .handle(request, None, async |_, _, _| {
                    panic!("unexpected resolution")
                })
                .await;
            refused(reply, status).await;
        }
    }

    async fn reject_before_resolution(request: Request<Body>, status: u16) {
        let result = authenticated(
            request,
            SCOPE,
            &MailboxAuthority::Owner,
            &Receipts::default(),
            async |_, _| panic!("unexpected resolution"),
            async |_, _| panic!("unexpected submission"),
        )
        .await;
        let reply = response(result);
        if status == 405 {
            assert_eq!(reply.headers()[header::ALLOW], "POST");
        }
        refused(reply, status).await;
    }

    #[tokio::test]
    async fn only_one_ordinary_bounded_post_reaches_resolution() {
        let mut req = post(ROP);
        *req.method_mut() = Method::GET;
        reject_before_resolution(req, 405).await;
        let mut req = post(&[0; 5]);
        req.headers_mut().remove(header::CONTENT_TYPE);
        reject_before_resolution(req, 415).await;
        for (name, value, status) in [
            (header::CONTENT_TYPE, mapi_http::CONTENT_TYPE, 415),
            (header::CONTENT_ENCODING, "gzip", 415),
            (header::CONTENT_LENGTH, "5", 413),
            (header::CONTENT_LENGTH, "3", 400),
            (header::CONTENT_LENGTH, "+4", 400),
            (header::TRANSFER_ENCODING, "chunked", 400),
            (header::TRAILER, "content-length", 400),
        ] {
            let mut req = post(ROP);
            req.headers_mut()
                .append(name, HeaderValue::from_static(value));
            reject_before_resolution(req, status).await;
        }
        let mut req = post(&[0; 5]);
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/mapi-http-extra"),
        );
        reject_before_resolution(req, 415).await;
        reject_before_resolution(post(&[0x32, 7, 2, 0, 0]), 413).await;
        reject_before_resolution(post(&[0x32, 7, 2]), 400).await;
        reject_before_resolution(post(&[0x33, 7, 2, 0]), 400).await;
        reject_before_resolution(post(&[0x32, 7, 2, 1]), 400).await;
    }

    #[tokio::test]
    async fn valid_prefix_cannot_hide_excess_data_or_transport_failure() {
        use hyper::body::Frame;

        for (last, status) in [
            (Ok(Frame::data(Bytes::from_static(&[0]))), 413),
            (Err(crate::BoxError::from("transport error")), 400),
        ] {
            let mut request = post(&[]);
            request
                .headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from_static("4"));
            let frames =
                futures_util::stream::iter([Ok(Frame::data(Bytes::from_static(ROP))), last]);
            *request.body_mut() = http_body_util::StreamBody::new(frames).boxed();
            reject_before_resolution(request, status).await;
        }
    }

    async fn reject_snapshot(
        resolved: ResolvedMessage<'_>,
        authority: MailboxAuthority,
        status: u16,
    ) {
        let mut req = post(ROP);
        req.headers_mut()
            .insert("x-send-as", HeaderValue::from_static("true"));
        let result = authenticated(
            req,
            SCOPE,
            &authority,
            &Receipts::default(),
            async move |_, _| Ok(resolved),
            async |_, _| panic!("unexpected submission"),
        )
        .await;
        refused(response(result), status).await;
    }

    #[tokio::test]
    async fn delegates_without_send_rights_never_resolve_handles() {
        for permission in [FullAccess, DelegatePermission::Read] {
            let result = authenticated(
                post(ROP),
                SCOPE,
                &MailboxAuthority::Delegated([permission].into()),
                &Receipts::default(),
                async |_, _| panic!("unexpected resolution"),
                async |_, _| panic!("unexpected submission"),
            )
            .await;
            refused(response(result), 403).await;
        }
    }

    #[tokio::test]
    async fn full_access_and_mismatched_or_revoked_send_grants_fail_closed() {
        for (mode, granted, other) in [
            (SendMode::SendAs, SendAs, SendOnBehalf),
            (SendMode::SendOnBehalf, SendOnBehalf, SendAs),
        ] {
            for permissions in [[FullAccess].into(), [FullAccess, other].into()] {
                reject_snapshot(
                    snapshot(mode),
                    MailboxAuthority::Delegated(permissions),
                    403,
                )
                .await;
            }
            let mut revoked = snapshot(mode);
            revoked.context.rights.send_as = false;
            revoked.context.rights.send_on_behalf = false;
            reject_snapshot(revoked, MailboxAuthority::Delegated([granted].into()), 403).await;
        }
        // A delegate who can resolve the handle still cannot pose as the owner.
        let forged = snapshot(SendMode::Owner);
        reject_snapshot(
            forged,
            MailboxAuthority::Delegated([FullAccess, SendAs].into()),
            403,
        )
        .await;
    }

    #[tokio::test]
    async fn handle_mailbox_and_message_policy_are_checked_before_submit() {
        let authority = MailboxAuthority::Delegated([SendAs].into());
        let mut wrong = snapshot(SendMode::SendAs);
        wrong.context.input_handle_index = 1;
        reject_snapshot(wrong, authority.clone(), 403).await;
        let mut wrong = snapshot(SendMode::SendAs);
        wrong.message.represented_mailbox_id = 33;
        wrong.context.rights.mailbox_id = 33;
        reject_snapshot(wrong, authority.clone(), 403).await;
        let mut missing = snapshot(SendMode::SendAs);
        missing.message.to = &[];
        reject_snapshot(missing, authority.clone(), 400).await;
        let mut protected = snapshot(SendMode::SendAs);
        protected.context.policy.encrypt_from = Some(Sensitivity::Normal);
        reject_snapshot(protected, authority, 403).await;
    }

    #[tokio::test]
    async fn originator_headers_cannot_switch_the_granted_mode() {
        let authority = MailboxAuthority::Delegated([FullAccess, SendAs, SendOnBehalf].into());
        let mut forged = snapshot(SendMode::SendAs);
        forged.message.sender = Some(ACTOR);
        reject_snapshot(forged, authority.clone(), 403).await;
        let mut hidden = snapshot(SendMode::SendOnBehalf);
        hidden.message.sender = None;
        reject_snapshot(hidden, authority.clone(), 403).await;
        let mut injected = snapshot(SendMode::SendOnBehalf);
        injected.message.sender = Some("actor@example.test\r\nBcc: victim@example.test");
        reject_snapshot(injected, authority.clone(), 400).await;
        let mut empty = snapshot(SendMode::SendAs);
        empty.message.from = "";
        reject_snapshot(empty, authority, 400).await;
        let mut owner = snapshot(SendMode::Owner);
        owner.message.mode = SendMode::SendAs;
        reject_snapshot(owner, MailboxAuthority::Owner, 403).await;
    }

    async fn dispatch<'a>(
        receipts: &Receipts,
        scope: SubmissionScope,
        resolved: ResolvedMessage<'a>,
        submit: impl AsyncFnOnce(ResolvedMessage<'a>, SubmitPlan) -> Result<(), DispatchError>,
    ) -> Result<u8, StatusCode> {
        authenticated(
            post(ROP),
            scope,
            &MailboxAuthority::Delegated([SendAs].into()),
            receipts,
            async move |_, _| Ok(resolved),
            submit,
        )
        .await
    }

    async fn unexpected_submit(_: ResolvedMessage<'_>, _: SubmitPlan) -> Result<(), DispatchError> {
        panic!("unexpected submission")
    }

    #[tokio::test]
    async fn only_bounded_and_digest_verified_files_reach_submit() {
        let file = StagedAttachment {
            filename: "file.bin",
            content: b"abc",
            sha256: Sha256::digest(b"abc").into(),
        };
        let authority = MailboxAuthority::Delegated([SendAs].into());
        let many = [file; MAX_ATTACHMENTS + 1];
        let mut excess = snapshot(SendMode::SendAs);
        excess.message.attachments = &many;
        reject_snapshot(excess, authority.clone(), 413).await;
        for filename in ["../file", "file\r\nheader"] {
            let files = [StagedAttachment { filename, ..file }];
            let mut bad = snapshot(SendMode::SendAs);
            bad.message.attachments = &files;
            reject_snapshot(bad, authority.clone(), 400).await;
        }

        let receipts = Receipts::default();
        let corrupt = [StagedAttachment {
            sha256: [0; 32],
            ..file
        }];
        let mut bad = snapshot(SendMode::SendAs);
        bad.message.attachments = &corrupt;
        let result = dispatch(&receipts, SCOPE, bad, unexpected_submit).await;
        refused(response(result), 400).await;

        let files = [file, file];
        let mut good = snapshot(SendMode::SendAs);
        good.message.attachments = &files;
        let result = dispatch(&receipts, SCOPE, good, async |resolved, _| {
            assert_eq!(resolved.message.attachments.len(), 2);
            Ok(())
        })
        .await;
        assert_eq!(result, Ok(2));

        // Rehash every file even on a retry with identical digest metadata.
        let changed = [
            file,
            StagedAttachment {
                content: b"abd",
                ..file
            },
        ];
        let mut bad = snapshot(SendMode::SendAs);
        bad.message.attachments = &changed;
        let result = dispatch(&receipts, SCOPE, bad, unexpected_submit).await;
        refused(response(result), 400).await;
    }

    #[tokio::test]
    async fn key_must_match_the_authenticated_scope_even_before_first_use() {
        let authority = MailboxAuthority::Delegated([SendAs].into());
        for scope in OTHER_SCOPES {
            let mut forged = snapshot(SendMode::SendAs);
            forged.key.scope = scope;
            reject_snapshot(forged, authority.clone(), 403).await;
        }
        let mut missing = snapshot(SendMode::SendAs);
        missing.key.id = [0; 16];
        reject_snapshot(missing, authority, 403).await;
    }

    #[tokio::test]
    async fn confirmed_retries_require_identical_scope_content_and_live_authority() {
        let receipts = Receipts::default();
        let message = || snapshot(SendMode::SendAs);
        let first = dispatch(&receipts, SCOPE, message(), async |_, _| Ok(())).await;
        assert_eq!(first, Ok(2));
        assert_eq!(
            dispatch(&receipts, SCOPE, message(), unexpected_submit).await,
            Ok(2)
        );
        for scope in OTHER_SCOPES {
            // A different valid principal and matching stage reuse the raw key.
            let mut other = message();
            other.key.scope = scope;
            other.context.rights.mailbox_id = scope.mailbox_id;
            other.message.represented_mailbox_id = scope.mailbox_id;
            let result = dispatch(&receipts, scope, other, unexpected_submit).await;
            refused(response(result), 403).await;
        }
        let mut edited = message();
        edited.message.non_attachment_content = b"edited";
        let result = dispatch(&receipts, SCOPE, edited, unexpected_submit).await;
        refused(response(result), 409).await;
        let mut moved = message();
        moved.message.bcc = moved.message.to;
        moved.message.to = &[];
        let result = dispatch(&receipts, SCOPE, moved, unexpected_submit).await;
        refused(response(result), 409).await;
        let mut revoked = message();
        revoked.context.rights.send_as = false;
        let result = dispatch(&receipts, SCOPE, revoked, unexpected_submit).await;
        refused(response(result), 403).await;
    }

    #[tokio::test]
    async fn in_flight_and_unknown_commit_retries_cannot_submit_twice() {
        let receipts = Receipts::default();
        let message = || snapshot(SendMode::SendAs);
        let first = dispatch(&receipts, SCOPE, message(), async |_, _| {
            let retry = dispatch(&receipts, SCOPE, message(), unexpected_submit).await;
            refused(response(retry), 503).await;
            Err(DispatchError::Unavailable)
        })
        .await;
        refused(response(first), 503).await;
        let retry = dispatch(&receipts, SCOPE, message(), unexpected_submit).await;
        refused(response(retry), 503).await;
    }

    #[tokio::test]
    async fn unmounted_sql_never_issues_a_success_receipt() {
        let receipts = Receipts::default();
        for _ in 0..2 {
            let result =
                dispatch(&receipts, SCOPE, snapshot(SendMode::SendAs), unmounted_sql).await;
            refused(response(result), 501).await;
        }
    }

    #[tokio::test]
    async fn only_confirmed_submissions_return_the_success_rop() {
        for (mode, authority) in [
            (SendMode::Owner, MailboxAuthority::Owner),
            (
                SendMode::SendAs,
                MailboxAuthority::Delegated([SendAs].into()),
            ),
            (
                SendMode::SendOnBehalf,
                MailboxAuthority::Delegated([SendOnBehalf].into()),
            ),
        ] {
            let result = authenticated(
                post(ROP),
                SCOPE,
                &authority,
                &Receipts::default(),
                async |logon, index| {
                    assert_eq!((logon, index), (7, 2));
                    let mut resolved = snapshot(mode);
                    resolved.context.rights.full_access = false;
                    Ok(resolved)
                },
                async |_, plan| {
                    assert_eq!(plan.mode, mode);
                    assert_eq!(plan.recipient_count, 1);
                    assert_eq!(
                        plan.sent_mailbox_ids,
                        if mode == SendMode::Owner {
                            vec![22]
                        } else {
                            vec![11, 22]
                        }
                    );
                    Ok(())
                },
            )
            .await;
            let reply = response(result);
            assert_eq!(reply.status(), 200);
            assert_eq!(reply.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert_eq!(reply.headers()["x-responsecode"], "0");
            assert_eq!(
                reply.headers()[header::CONTENT_TYPE],
                mapi_http::CONTENT_TYPE
            );
            assert_eq!(
                reply
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .as_ref(),
                &[0x32, 2, 0, 0, 0, 0]
            );
        }
        let result = authenticated(
            post(ROP),
            SCOPE,
            &MailboxAuthority::Delegated([SendAs].into()),
            &Receipts::default(),
            async |_, _| Ok(snapshot(SendMode::SendAs)),
            async |_, _| Err(DispatchError::Unavailable),
        )
        .await;
        refused(response(result), 503).await;
    }
}
