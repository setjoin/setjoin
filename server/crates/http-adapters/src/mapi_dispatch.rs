//! Opt-in MAPI/HTTP dispatch. The host authenticates the caller and resolves
//! the transport session on every request.
//! OAB and server-local checkpoints have separate admission and framing.
#![forbid(unsafe_code)]

use crate::{
    mapi_emsmdb_adapter as emsmdb, mapi_http_handler::ReplyCheck, mapi_ics_sync_adapter as ics,
    Body,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{header, header::HeaderValue, Request, Response, StatusCode};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{ActorId, Generation},
};
use setjoin_http_wire::{mapi_http as mapi, mapi_ics_sync_state::SyncScope, mapi_rop_codec as rop};
use tokio::sync::Mutex;

pub use emsmdb::{DispatchError, Operation, ReadOnlyMessage, Reply, Scope};

#[derive(Default)]
pub struct MapiDispatchService {
    pub enabled: bool,
}

/// The backend retains the session for this authenticated transport only.
/// Invalidate it on revocation or transport loss. EMSMDB Disconnect leaves
/// NSPI bound. Client correlation IDs are never session identifiers.
pub struct MapiBinding<'a> {
    pub mailbox_dn: &'a str,
    pub scope: Scope<'a>,
    pub session: &'a Mutex<Session<'static>>,
}

impl MapiBinding<'_> {
    /// The gateway already verified the singleton credential and resolved
    /// this transport. Keep it locked through the operation and reply.
    pub async fn dispatch(
        self,
        request: Request<Body>,
        principal: &MailboxPrincipal,
        current: AuthorityKey,
        execute: impl AsyncFnOnce(
            &MailboxPrincipal,
            Scope<'_>,
            Operation<'_>,
        ) -> Result<Reply<'static>, DispatchError>,
    ) -> Response<Body> {
        let mut session = self.session.lock().await;
        let admission = Admission {
            principal,
            current,
            mailbox_dn: self.mailbox_dn,
            scope: self.scope,
            session: &mut session,
        };
        MapiDispatchService { enabled: true }
            .dispatch(request, async move |_| Some(admission), execute)
            .await
    }

    /// Keep the owner locked while validating the actual adapter output.
    /// Cancellation and malformed replies drop all staged additions and keep
    /// old leases alive. Revocation always wins, even on a failed dispatch.
    pub(crate) async fn dispatch_execute(
        self,
        principal: &MailboxPrincipal,
        current: AuthorityKey,
        execute: impl AsyncFnOnce(
            &MailboxPrincipal,
            Scope<'_>,
            Operation<'_>,
        ) -> Result<Reply<'static>, DispatchError>,
        check: ReplyCheck<'_>,
    ) -> Result<Response<Body>, mapi::Error> {
        let request = check.execute_request()?;
        let mut session = self.session.lock().await;
        let mut staged = session.stage_execute();
        let admission = Admission {
            principal,
            current,
            mailbox_dn: self.mailbox_dn,
            scope: self.scope,
            session: &mut staged,
        };
        let reply = MapiDispatchService { enabled: true }
            .dispatch(request, async move |_| Some(admission), execute)
            .await;
        let candidate = staged.owner.handles;
        if candidate.is_none() {
            session.revoke();
        }
        if !reply.status().is_success() {
            return Ok(crate::mapi_http_handler::refusal(reply.status()));
        }
        let candidate = candidate.ok_or(mapi::Error::InvalidStatus)?;
        let bytes = reply
            .into_body()
            .collect()
            .await
            .map_err(|_| mapi::Error::Truncated)?
            .to_bytes();
        let payload = bytes
            .strip_prefix(b"DONE\r\n\r\n")
            .ok_or(mapi::Error::Truncated)?;
        let live = session
            .owner
            .handles
            .as_mut()
            .ok_or(mapi::Error::InvalidStatus)?;
        let before = live.retained_handles();
        let after = candidate.retained_handles();
        let retained = match (before.as_deref(), after.as_deref()) {
            (Some(before), Some(after)) => Some((before, after)),
            (None, None) => None,
            _ => return Err(mapi::Error::InvalidStatus),
        };
        let (response, publish) = check.validate(payload, retained)?;
        if publish {
            live.publish_execute(candidate);
        }
        Ok(response)
    }
}

/// For one verified request. Resolve the session from the authenticated
/// transport, and the current authority, scope and legacy DN from live
/// membership. Discard the session on revocation or transport loss.
pub struct Admission<'a, 's> {
    pub principal: &'a MailboxPrincipal,
    pub current: AuthorityKey,
    pub mailbox_dn: &'a str,
    pub scope: Scope<'a>,
    pub session: &'a mut Session<'s>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Endpoint {
    Mailbox,
    Directory,
}

impl Endpoint {
    pub(crate) fn from_path(path: &str) -> Option<Self> {
        if path.eq_ignore_ascii_case("/mapi/emsmdb") || path.eq_ignore_ascii_case("/mapi/emsmdb/") {
            Some(Self::Mailbox)
        } else if path.eq_ignore_ascii_case("/mapi/nspi")
            || path.eq_ignore_ascii_case("/mapi/nspi/")
        {
            Some(Self::Directory)
        } else {
            None
        }
    }

    // Check the entire batch before exposing any of it to the backend.
    fn permits(self, operation: &Operation<'_>, mailbox_dn: &str) -> bool {
        match (self, operation) {
            (Self::Mailbox, Operation::Connect(mapi::Request::Connect { user_dn, .. })) => {
                *user_dn == mailbox_dn
            }
            (Self::Mailbox, Operation::Execute { requests, .. }) => requests.iter().all(|request| {
                !matches!(request, rop::Request::Logon { essdn: Some(dn), .. } if *dn != mailbox_dn)
            }),
            (Self::Mailbox, Operation::Disconnect | Operation::FreeBusy { .. })
            | (Self::Directory, Operation::Directory(_)) => true,
            _ => false,
        }
    }
}

/// A single transport's mailbox objects and independent NSPI binding.
/// Keep the grant that opened the session, including its agent restriction.
pub struct Session<'s> {
    owner: HandleOwner<emsmdb::Session<'s>>,
    scope: Scope<'s>,
    impersonator: Option<ActorId>,
}

impl<'s> Session<'s> {
    pub fn new(principal: &MailboxPrincipal, scope: Scope<'s>) -> Result<Self, StatusCode> {
        Ok(Self {
            scope,
            impersonator: principal.impersonator(),
            owner: HandleOwner {
                authority: authority(principal),
                grant: principal.agent_grant_id().map(str::to_owned),
                handles: Some(emsmdb::Session::new(principal, scope)?),
                mailbox_closed: false,
            },
        })
    }

    /// Evict both endpoints when a live transport loses its grant.
    pub fn revoke(&mut self) {
        self.owner.handles = None;
    }

    fn stage_execute(&self) -> Self {
        Self {
            scope: self.scope,
            impersonator: self.impersonator,
            owner: HandleOwner {
                authority: self.owner.authority,
                grant: self.owner.grant.clone(),
                handles: self
                    .owner
                    .handles
                    .as_ref()
                    .map(emsmdb::Session::stage_execute),
                mailbox_closed: self.owner.mailbox_closed,
            },
        }
    }
}

impl Admission<'_, '_> {
    fn validate(&mut self, endpoint: Endpoint) -> bool {
        if self.principal.generation() == Generation(0)
            || self.current.generation == Generation(0)
            || self.mailbox_dn.is_empty()
            || self.session.scope != self.scope
            || self.session.impersonator != self.principal.impersonator()
            || self.principal.require_read().is_err()
        {
            self.session.revoke();
            return false;
        }
        self.session.owner.admit(
            authority(self.principal),
            self.principal.agent_grant_id(),
            self.current,
            endpoint,
        )
    }
}

fn authority(principal: &MailboxPrincipal) -> AuthorityKey {
    AuthorityKey {
        actor: principal.actor(),
        scope: ResourceScope::Mailbox(principal.mailbox()),
        generation: principal.generation(),
    }
}

struct HandleOwner<T> {
    authority: AuthorityKey,
    grant: Option<String>,
    handles: Option<T>,
    mailbox_closed: bool,
}

impl<T> HandleOwner<T> {
    fn admit(
        &mut self,
        principal: AuthorityKey,
        grant: Option<&str>,
        current: AuthorityKey,
        endpoint: Endpoint,
    ) -> bool {
        if self.authority != principal
            || self.grant.as_deref() != grant
            || principal.check_current(current).is_err()
        {
            self.handles = None;
        }
        self.handles.is_some() && (!self.mailbox_closed || endpoint == Endpoint::Directory)
    }

    fn finish_dispatch(&mut self, disconnected: bool, status: StatusCode) {
        // EMSMDB has already retired the store and its objects. Keep refusing
        // mailbox and ICS requests before body reads without evicting NSPI.
        if disconnected && status.is_success() {
            self.mailbox_closed = true;
        }
    }
}

fn credential(request: &Request<Body>) -> Option<&HeaderValue> {
    let mut credentials = request.headers().get_all(header::AUTHORIZATION).iter();
    let value = credentials.next()?;
    (credentials.next().is_none() && !value.is_empty() && value.len() <= mapi::MAX_HEADER_BYTES)
        .then_some(value)
}

impl MapiDispatchService {
    /// Server-local checkpoint POST, separate from EMSMDB ROP framing. The
    /// host selects the authorized folder/configuration and retains the
    /// session lock through the entire sync, including post-commit delivery
    /// for uploads.
    pub async fn dispatch_ics<'a, 's: 'a>(
        &self,
        request: Request<Body>,
        authenticate: impl AsyncFnOnce(&HeaderValue) -> Option<(Admission<'a, 's>, ics::SyncBatch<'a>)>,
        host: &mut impl ics::IcsHost,
    ) -> Response<Body> {
        if !self.enabled {
            return refusal(StatusCode::NOT_FOUND);
        }
        let Some(value) = credential(&request) else {
            return refusal(StatusCode::UNAUTHORIZED);
        };
        let Some((mut admission, batch)) = authenticate(value).await else {
            return refusal(StatusCode::UNAUTHORIZED);
        };
        if !admission.validate(Endpoint::Mailbox) {
            return refusal(StatusCode::FORBIDDEN);
        }
        let principal = admission.principal;
        let upload = if batch.changes.is_empty() {
            None
        } else {
            let Ok(capability) = principal.require_mutate() else {
                return refusal(StatusCode::FORBIDDEN);
            };
            Some(ics::OstUpload {
                capability,
                changes: batch.changes,
            })
        };
        let stream = ics::SyncStream {
            scope: SyncScope {
                tenant_id: admission.scope.context.tenant_id(),
                mailbox_id: principal.mailbox().get(),
                folder_id: batch.folder_id,
            },
            configuration_id: batch.configuration_id,
            authority: admission.current,
            impersonator: principal.impersonator(),
            grant: principal.agent_grant_id(),
        };
        let result = ics::synchronize(request, stream, batch.limit, upload, host).await;
        if matches!(result, Err(ics::Refusal::Revoked)) {
            admission.session.revoke();
        }
        ics::local_response(result)
    }

    /// Verify the single opaque Authorization field with the host's NTLM or
    /// Negotiate provider. Return None for any other scheme, failed handshake,
    /// or missing live credentials. Cookies and URI fields never reach it.
    /// The backend must authorize object and directory access within the
    /// supplied scope, including a live grant check at the point of use.
    pub async fn dispatch<'a, 's: 'a, 'r>(
        &self,
        request: Request<Body>,
        authenticate: impl AsyncFnOnce(&HeaderValue) -> Option<Admission<'a, 's>>,
        execute: impl AsyncFnOnce(
            &MailboxPrincipal,
            Scope<'_>,
            Operation<'_>,
        ) -> Result<Reply<'r>, DispatchError>,
    ) -> Response<Body> {
        let Some(endpoint) = Endpoint::from_path(request.uri().path()).filter(|_| self.enabled)
        else {
            return refusal(StatusCode::NOT_FOUND);
        };
        let Some(value) = credential(&request) else {
            return refusal(StatusCode::UNAUTHORIZED);
        };
        let Some(mut admission) = authenticate(value).await else {
            return refusal(StatusCode::UNAUTHORIZED);
        };
        if !admission.validate(endpoint) {
            return refusal(StatusCode::FORBIDDEN);
        }
        let Admission {
            principal,
            mailbox_dn,
            scope,
            session,
            ..
        } = admission;
        let Some(handles) = session.owner.handles.as_mut() else {
            return refusal(StatusCode::FORBIDDEN);
        };

        // The adapter checks read permission and the session's original
        // actor, impersonator, mailbox, generation, tenant, ABP and session ID
        // before parsing, then resolves all ROP handles in that session.
        let admission = emsmdb::Admission {
            principal,
            current: scope,
            session: handles,
        };
        let mut disconnected = false;
        let response = emsmdb::MapiEmsmdbAdapter { enabled: true }
            .handle(request, Some(admission), async |principal, operation| {
                if !endpoint.permits(&operation, mailbox_dn) {
                    return Err(DispatchError::Forbidden);
                }
                let disconnect = matches!(operation, Operation::Disconnect);
                let reply = execute(principal, scope, operation).await?;
                disconnected = disconnect
                    && matches!(
                        reply,
                        Reply::Mailbox(mapi::Response::Disconnect { error_code: 0 })
                    );
                Ok(reply)
            })
            .await;
        if handles.revoked() {
            session.revoke();
        } else {
            session
                .owner
                .finish_dispatch(disconnected, response.status());
        }
        response
    }
}

fn refusal(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(
        Empty::<Bytes>::new()
            .map_err(|never| match never {})
            .boxed(),
    );
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if status != StatusCode::NOT_FOUND {
        headers.insert("x-responsecode", HeaderValue::from_static("1"));
    }
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("NTLM, Negotiate"),
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;
    use setjoin_contracts::ids::{InvalidId, MailboxId};
    use setjoin_http_wire::{mapi_nspi as nspi, mapi_rop};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    const STORE: &str = "/mapi/emsmdb/?MailboxId=other";
    const DIRECTORY: &str = "/mapi/nspi/";
    const DN: &str = "/o=Example/cn=Owner";
    const ENABLED: MapiDispatchService = MapiDispatchService { enabled: true };

    fn unread(path: &'static str) -> (Request<Body>, Arc<AtomicBool>) {
        let polled = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&polled);
        let mut request: Request<Body> = Request::new(
            Full::new(Bytes::from_static(b"unread"))
                .map_frame(move |frame| {
                    flag.store(true, Ordering::Relaxed);
                    frame
                })
                .map_err(|never| match never {})
                .boxed(),
        );
        *request.method_mut() = hyper::Method::POST;
        *request.uri_mut() = hyper::Uri::from_static(path);
        let headers = request.headers_mut();
        headers.append("x-requesttype", HeaderValue::from_static("invalid"));
        headers.append("x-requesttype", HeaderValue::from_static("Connect"));
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("invalid"));
        (request, polled)
    }

    async fn assert_refusal(reply: Response<Body>, status: StatusCode) {
        assert_eq!(reply.status(), status);
        let headers = reply.headers();
        assert_eq!(
            headers.get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("private, no-store"))
        );
        assert!(!headers.contains_key(header::CONTENT_TYPE));
        let values = |name| {
            headers
                .get_all(name)
                .iter()
                .map(HeaderValue::as_bytes)
                .collect::<Vec<_>>()
        };
        if status == StatusCode::UNAUTHORIZED {
            assert_eq!(
                values(header::WWW_AUTHENTICATE),
                [b"NTLM, Negotiate".as_slice()]
            );
        } else {
            assert!(!headers.contains_key(header::WWW_AUTHENTICATE));
        }
        if status == StatusCode::NOT_FOUND {
            assert!(!headers.contains_key("x-responsecode"));
        } else {
            assert_eq!(
                values(header::HeaderName::from_static("x-responsecode")),
                [b"1".as_slice()]
            );
        }
        assert!(reply
            .into_body()
            .collect()
            .await
            .is_ok_and(|body| body.to_bytes().is_empty()));
    }

    async fn reject_before_lookup(
        service: &MapiDispatchService,
        (request, polled): (Request<Body>, Arc<AtomicBool>),
        status: StatusCode,
    ) {
        let mut verified = false;
        let mut executed = false;
        let reply = service
            .dispatch(
                request,
                async |_| {
                    verified = true;
                    None
                },
                async |_, _, _| {
                    executed = true;
                    Err(DispatchError::Forbidden)
                },
            )
            .await;
        assert!(!verified && !executed && !polled.load(Ordering::Relaxed));
        assert_refusal(reply, status).await;
    }

    #[tokio::test]
    async fn authentication_precedes_method_headers_and_body_on_both_endpoints() {
        for path in [STORE, DIRECTORY] {
            reject_before_lookup(&ENABLED, unread(path), StatusCode::UNAUTHORIZED).await;
            let (mut request, polled) = unread(path);
            *request.method_mut() = hyper::Method::GET;
            request.headers_mut().insert(
                header::AUTHORIZATION,
                HeaderValue::from_static("NTLM opaque"),
            );
            let mut verified = false;
            let mut executed = false;
            let reply = ENABLED
                .dispatch(
                    request,
                    async |credential| {
                        assert_eq!(credential, "NTLM opaque");
                        verified = true;
                        None
                    },
                    async |_, _, _| {
                        executed = true;
                        Err(DispatchError::Forbidden)
                    },
                )
                .await;
            assert!(verified && !executed && !polled.load(Ordering::Relaxed));
            assert_refusal(reply, StatusCode::UNAUTHORIZED).await;
        }
    }

    #[tokio::test]
    async fn cookie_only_and_ambiguous_credentials_cannot_resolve_a_session() {
        for path in [STORE, DIRECTORY] {
            for credentials in [vec![], vec![""], vec!["NTLM a", "Negotiate b"]] {
                let (mut request, polled) = unread(path);
                let headers = request.headers_mut();
                headers.insert(
                    header::COOKIE,
                    HeaderValue::from_static("MapiContext=other"),
                );
                headers.insert("x-user-id", HeaderValue::from_static("7"));
                for credential in credentials {
                    headers.append(header::AUTHORIZATION, HeaderValue::from_static(credential));
                }
                reject_before_lookup(&ENABLED, (request, polled), StatusCode::UNAUTHORIZED).await;
            }
        }
    }

    #[tokio::test]
    async fn disabled_or_unrelated_paths_do_not_expose_an_authentication_challenge() {
        for path in [STORE, DIRECTORY] {
            reject_before_lookup(
                &MapiDispatchService::default(),
                unread(path),
                StatusCode::NOT_FOUND,
            )
            .await;
        }
        for path in [
            "/OAB/1/2/patch",
            "/mapi/emsmdb//",
            "/mapi/nspi/extra",
            "/mapi/%6espi/",
        ] {
            reject_before_lookup(&ENABLED, unread(path), StatusCode::NOT_FOUND).await;
        }
    }

    fn owner_key() -> Result<AuthorityKey, InvalidId> {
        Ok(AuthorityKey {
            actor: ActorId::new(7)?,
            scope: ResourceScope::Mailbox(MailboxId::new(9)?),
            generation: Generation(5),
        })
    }

    #[tokio::test]
    async fn revocation_permanently_evicts_handles() -> Result<(), InvalidId> {
        let owner = owner_key()?;
        let open = || HandleOwner {
            authority: owner,
            grant: Some("grant-a".into()),
            handles: Some(42),
            mailbox_closed: false,
        };
        let grant = Some("grant-a");
        assert!(open().admit(owner, grant, owner, Endpoint::Mailbox));
        assert!(!open().admit(owner, None, owner, Endpoint::Mailbox));
        assert!(!open().admit(owner, Some("grant-b"), owner, Endpoint::Mailbox));
        for current in [
            AuthorityKey {
                scope: ResourceScope::Mailbox(MailboxId::new(10)?),
                ..owner
            },
            AuthorityKey {
                actor: ActorId::new(8)?,
                ..owner
            },
            AuthorityKey {
                generation: Generation(6),
                ..owner
            },
            AuthorityKey {
                scope: ResourceScope::User(owner.actor),
                ..owner
            },
        ] {
            // Both a fresh principal reusing a foreign handle and a
            // stale principal paired with a newer live lookup must fail.
            assert!(!open().admit(current, grant, current, Endpoint::Mailbox));
            let mut handle = open();
            assert!(!handle.admit(owner, grant, current, Endpoint::Mailbox));
            assert!(handle.handles.is_none());
            assert!(!handle.admit(owner, grant, owner, Endpoint::Mailbox));

            let mut handle = open();
            handle.finish_dispatch(true, StatusCode::OK);
            assert!(!handle.admit(owner, grant, current, Endpoint::Directory));
            assert!(handle.handles.is_none());
            assert!(!handle.admit(owner, grant, owner, Endpoint::Directory));
        }
        assert_refusal(refusal(StatusCode::FORBIDDEN), StatusCode::FORBIDDEN).await;
        Ok(())
    }

    #[test]
    fn mailbox_disconnect_preserves_bound_nspi_until_unbind() -> Result<(), nspi::Error> {
        let key = owner_key().map_err(|_| nspi::Error::InvalidScope)?;
        let context = nspi::SessionContext::new(1, "staff", [1; 16])?;
        let mut directory = nspi::SessionHandle::new(context);
        let frame = |body| mapi::Frame {
            body,
            auxiliary: vec![],
        };
        directory.parse_request(context, nspi::RequestType::Bind, &[0; 9])?;
        directory.encode_response(
            context,
            &frame(nspi::Response::Bind {
                error_code: 0,
                server_guid: [7; 16],
            }),
        )?;
        let mut owner = HandleOwner {
            authority: key,
            grant: None,
            handles: Some(directory),
            mailbox_closed: false,
        };
        owner.finish_dispatch(false, StatusCode::OK);
        owner.finish_dispatch(true, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(owner.admit(key, None, key, Endpoint::Mailbox));
        owner.finish_dispatch(true, StatusCode::OK);
        assert!(!owner.admit(key, None, key, Endpoint::Mailbox));
        assert!(owner.admit(key, None, key, Endpoint::Directory));

        let directory = owner.handles.as_mut().ok_or(nspi::Error::InvalidSession)?;
        let mut query = [0; 15];
        query[6] = 1; // One row, no explicit table or columns.
        directory.parse_request(context, nspi::RequestType::QueryRows, &query)?;
        directory.encode_response(
            context,
            &frame(nspi::Response::QueryRows {
                error_code: 0,
                state: None,
                rows: None,
            }),
        )?;
        directory.parse_request(context, nspi::RequestType::Unbind, &[0; 8])?;
        directory.encode_response(context, &frame(nspi::Response::Unbind { error_code: 1 }))?;
        assert!(matches!(
            directory.parse_request(context, nspi::RequestType::QueryRows, &query),
            Err(nspi::Error::InvalidSession)
        ));
        Ok(())
    }

    #[test]
    fn connect_and_disconnect_are_mailbox_only_and_ignore_query_identity() -> Result<(), mapi::Error>
    {
        let (request, _) = unread(STORE);
        let store = Endpoint::Mailbox;
        assert_eq!(Endpoint::from_path(request.uri().path()), Some(store));
        let mut body = DN.as_bytes().to_vec();
        body.extend([0; 21]);
        let connect = mapi::parse_request(mapi::RequestType::Connect, &body)?;
        let operation = Operation::Connect(connect.body);
        assert!(store.permits(&operation, DN));
        assert!(!store.permits(&operation, "/o=Example/cn=Other"));
        assert!(store.permits(&Operation::Disconnect, DN));
        assert!(!store.permits(&Operation::NextPatch, DN));
        assert!(!Endpoint::Directory.permits(&operation, DN));
        assert!(!Endpoint::Directory.permits(&Operation::Disconnect, DN));
        Ok(())
    }

    #[test]
    fn execute_checks_all_logon_targets_before_dispatch() -> Result<(), rop::Error> {
        let store = Endpoint::Mailbox;
        assert_eq!(Endpoint::from_path("/MAPI/EMSMDB"), Some(store));
        let logon = |id, essdn| rop::Request::Logon {
            logon_id: id,
            output_handle_index: id,
            logon_flags: 1,
            open_flags: 0,
            store_state: 0,
            essdn,
        };
        for (target, allowed) in [(None, true), (Some(DN), true), (Some("/o=Other"), false)] {
            let bytes = rop::encode_requests(&[logon(0, Some(DN)), logon(1, target)])?;
            let requests = rop::decode_requests(&bytes)?;
            let operation = Operation::Execute {
                flags: 0,
                requests: &requests,
                handles: &[mapi_rop::EMPTY_HANDLE; 2],
                message: None,
                max_out: 512,
            };
            assert_eq!(store.permits(&operation, DN), allowed);
            assert!(!Endpoint::Directory.permits(&operation, DN));
        }
        Ok(())
    }

    #[test]
    fn nspi_routes_only_directory_operations_under_the_bound_session() -> Result<(), nspi::Error> {
        let directory = Endpoint::Directory;
        assert_eq!(Endpoint::from_path(DIRECTORY), Some(directory));
        let owner = nspi::SessionContext::new(1, "staff", [1; 16])?;
        let other = nspi::SessionContext::new(1, "staff", [2; 16])?;
        let mut handle = nspi::SessionHandle::new(owner);
        assert!(matches!(
            handle.parse_request(other, nspi::RequestType::Bind, &[0; 9]),
            Err(nspi::Error::InvalidSession)
        ));
        let bind = handle.parse_request(owner, nspi::RequestType::Bind, &[0; 9])?;
        let operation = Operation::Directory(bind.body);
        assert!(directory.permits(&operation, DN));
        assert!(!Endpoint::Mailbox.permits(&operation, DN));
        assert!(!directory.permits(&Operation::NextPatch, DN));
        Ok(())
    }
}
