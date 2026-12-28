//! SOAP 1.1 adapter for single-folder reads and complete permission replacements.
//! The host resolves the target in the verified mailbox and must bind any write
//! atomically to that same live snapshot.
#![forbid(unsafe_code)]

use std::borrow::Cow;

pub use crate::ews_oof_adapter::DispatchError;
use crate::{Body, RequestContext};
use hyper::header::{self, HeaderValue};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use quick_xml::events::Event;
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::NsReader;
use setjoin_authz::principals::{DelegatePermission, MailboxAuthority, MailboxPrincipal};
use setjoin_http_wire::ews_conversation::FolderId;
use setjoin_http_wire::ews_folder_perms::{
    Account, Caller, Folder, MailboxGrants, Permission, PermissionSet, Rights, UserId, MAX_ENTRIES,
};
use setjoin_http_wire::ews_sync_hierarchy::FolderShape;
use setjoin_http_wire::{ews_soap, input, response};

#[derive(Default)]
pub struct EwsFolderPermsAdapter {
    pub enabled: bool,
}

/// Trusted directory, actual owner and complete stored ACL for the requested
/// folder. The caller is the verified actor's canonical account in this tenant.
pub struct Snapshot<'a> {
    pub id: &'a FolderId,
    pub folder: Folder<'a>,
    pub caller: Account<'a>,
    pub current: PermissionSet<'a>,
}

/// Only the owner can inspect the ACL or replace it. Effective rights apply
/// solely to the resolved folder and confer no message submission authority.
#[derive(Debug, Eq, PartialEq)]
pub enum Operation<'a> {
    /// Return the resolved folder ID and only the selected hierarchy fields.
    /// Even AllProperties excludes the ACL and effective rights.
    GetFolder(FolderShape),
    EffectiveRights(Rights),
    GetPermissions(PermissionSet<'a>),
    ReplacePermissions(PermissionSet<'a>),
}

struct Scope<'a> {
    actor: i64,
    mailbox: i64,
    authority: &'a MailboxAuthority,
}

enum Action<'a> {
    GetFolder(FolderShape),
    EffectiveRights,
    GetPermissions,
    ReplaceFolder(Vec<Permission<'a>>),
    ReplaceCalendar(Vec<Permission<'a>>),
}

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
type Result<T> = std::result::Result<T, StatusCode>;

impl EwsFolderPermsAdapter {
    /// Resolve is read-only. Dispatch returns the complete encoded SOAP reply
    /// after the host has committed the authorized operation.
    pub async fn handle<'a>(
        &self,
        request: Request<Body>,
        principal: Option<&MailboxPrincipal>,
        ctx: &RequestContext,
        request_id: &str,
        resolve: impl AsyncFnOnce(
            &MailboxPrincipal,
            &FolderId,
        ) -> std::result::Result<Snapshot<'a>, DispatchError>,
        dispatch: impl AsyncFnOnce(
            &MailboxPrincipal,
            &FolderId,
            Operation<'_>,
        ) -> std::result::Result<String, DispatchError>,
    ) -> Response<Body> {
        if !self.enabled {
            return response::empty_response(StatusCode::NOT_FOUND, ctx.identity.proto, request_id);
        }
        let Some(principal) = principal else {
            let mut reply =
                response::empty_response(StatusCode::UNAUTHORIZED, ctx.identity.proto, request_id);
            reply.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
            );
            return reply;
        };
        let scope = Scope {
            actor: principal.actor().get(),
            mailbox: principal.mailbox().get(),
            authority: principal.authority(),
        };
        authenticated(
            request,
            ctx,
            request_id,
            scope,
            async move |id| resolve(principal, id).await,
            async move |id, op| dispatch(principal, id, op).await,
        )
        .await
    }
}

fn soap_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(value) = values
        .next()
        .filter(|v| v.len() <= 128)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let mut parts = value.split(';').map(str::trim_ascii);
    values.next().is_none()
        && parts
            .next()
            .is_some_and(|v| v.eq_ignore_ascii_case("text/xml"))
        && parts.next().is_none_or(|v| {
            v.eq_ignore_ascii_case("charset=utf-8") || v.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
        && parts.next().is_none()
}

fn failure(error: DispatchError) -> StatusCode {
    match error {
        DispatchError::Forbidden => DENIED,
        DispatchError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        DispatchError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

async fn authenticated<'a>(
    mut request: Request<Body>,
    ctx: &RequestContext,
    request_id: &str,
    scope: Scope<'_>,
    resolve: impl AsyncFnOnce(&FolderId) -> std::result::Result<Snapshot<'a>, DispatchError>,
    dispatch: impl AsyncFnOnce(&FolderId, Operation<'_>) -> std::result::Result<String, DispatchError>,
) -> Response<Body> {
    let reject = |status| response::empty_response(status, ctx.identity.proto, request_id);
    if request.method() != Method::POST {
        let mut reply = reject(StatusCode::METHOD_NOT_ALLOWED);
        reply
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return reply;
    }
    if request.headers().contains_key(header::CONTENT_ENCODING)
        || !soap_content_type(request.headers())
    {
        return reject(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let body = match input::read_body(&mut request, ews_soap::MAX_BODY_BYTES).await {
        Ok(body) => body,
        Err(413) => return reject(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => return reject(BAD),
    };
    let (id, action) = match decode(&body) {
        Ok(request) => request,
        Err(status) => return reject(status),
    };
    let snapshot = match resolve(&id).await {
        Ok(snapshot) => snapshot,
        Err(error) => return reject(failure(error)),
    };
    let operation = match authorize(scope, &id, snapshot, &action) {
        Ok(operation) => operation,
        Err(status) => return reject(status),
    };
    let xml = match dispatch(&id, operation).await {
        Ok(xml) if !xml.is_empty() && xml.len() <= ews_soap::MAX_BODY_BYTES => xml,
        Ok(_) => return reject(StatusCode::INTERNAL_SERVER_ERROR),
        Err(error) => return reject(failure(error)),
    };
    let mut reply = response::plain_response(xml, StatusCode::OK, ctx.identity.proto, request_id);
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/xml; charset=utf-8"),
    );
    reply
}

fn authorize<'a>(
    scope: Scope<'_>,
    id: &FolderId,
    snapshot: Snapshot<'a>,
    action: &'a Action<'a>,
) -> Result<Operation<'a>> {
    let Snapshot {
        id: resolved,
        folder,
        caller,
        current,
    } = snapshot;
    if id != resolved
        || scope.actor != caller.principal.user_id
        || scope.mailbox != folder.mailbox_id
        || scope.authority.is_owner() != (caller.principal == folder.owner)
    {
        return Err(DENIED);
    }

    // FullAccess controls folder access. Each send flag needs its own grant.
    let grants = match scope.authority {
        MailboxAuthority::Owner => None,
        MailboxAuthority::Delegated(permissions) => Some(MailboxGrants {
            grantee: caller.principal,
            mailbox_id: scope.mailbox,
            full_access: permissions.contains(&DelegatePermission::FullAccess),
            send_as: permissions.contains(&DelegatePermission::SendAs),
            send_on_behalf: permissions.contains(&DelegatePermission::SendOnBehalf),
        }),
    };
    let actor = Caller::Authenticated(caller);
    let rights = folder
        .evaluate(actor, current, grants)
        .map_err(|_| DENIED)?;
    let proposed = match action {
        Action::GetFolder(shape) if rights.folder_visible => {
            return Ok(Operation::GetFolder(*shape))
        }
        Action::EffectiveRights if rights.folder_visible => {
            return Ok(Operation::EffectiveRights(rights))
        }
        Action::GetPermissions if rights.change_permissions => {
            return Ok(Operation::GetPermissions(current))
        }
        Action::ReplaceFolder(entries) => PermissionSet::Folder(entries),
        Action::ReplaceCalendar(entries) => PermissionSet::Calendar(entries),
        _ => return Err(DENIED),
    };
    folder
        .authorize_replacement(actor, proposed)
        .map_err(|_| DENIED)?;
    Ok(Operation::ReplacePermissions(proposed))
}

const SOAP: &[u8] = b"http://schemas.xmlsoap.org/soap/envelope/";
const MESSAGES: &[u8] = b"http://schemas.microsoft.com/exchange/services/2006/messages";
const TYPES: &[u8] = b"http://schemas.microsoft.com/exchange/services/2006/types";
const MAX_ATTRIBUTES: usize = 64;

fn decode(body: &[u8]) -> Result<(FolderId, Action<'_>)> {
    match ews_soap::classify_request(body) {
        Ok(ews_soap::Operation::GetFolder | ews_soap::Operation::UpdateFolder) => {}
        Ok(_) | Err(ews_soap::SoapError::UnsupportedOperation) => {
            return Err(StatusCode::NOT_IMPLEMENTED)
        }
        Err(ews_soap::SoapError::TooLarge) => return Err(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => return Err(BAD),
    }
    let text = std::str::from_utf8(body).map_err(|_| BAD)?;
    if text.contains('&') || text.contains("]]>") {
        return Err(BAD);
    }
    let mut reader = NsReader::from_str(text.strip_prefix('\u{feff}').unwrap_or(text));
    reader.config_mut().expand_empty_elements = true;
    reader
        .resolver_mut()
        .set_max_declarations_per_element(MAX_ATTRIBUTES);
    let mut xml = Soap {
        reader,
        event: Event::Eof,
    };
    xml.advance()?;
    if matches!(xml.event, Event::Decl(_)) {
        xml.advance()?;
    }
    xml.open(SOAP, b"Envelope")?;
    if xml.at(SOAP, b"Header") {
        xml.open(SOAP, b"Header")?;
        if xml.at(TYPES, b"RequestServerVersion") {
            xml.attribute(b"Version")?;
        }
        xml.close()?;
    }
    xml.open(SOAP, b"Body")?;
    let request = if xml.at(MESSAGES, b"GetFolder") {
        xml.get()?
    } else if xml.at(MESSAGES, b"UpdateFolder") {
        xml.update()?
    } else {
        return Err(StatusCode::NOT_IMPLEMENTED);
    };
    xml.close()?; // operation
    xml.close()?; // Body
    xml.close()?; // Envelope
    matches!(xml.event, Event::Eof)
        .then_some(request)
        .ok_or(BAD)
}

struct Soap<'a> {
    reader: NsReader<&'a [u8]>,
    event: Event<'a>,
}

impl<'a> Soap<'a> {
    fn advance(&mut self) -> Result<()> {
        loop {
            self.event = self.reader.read_event().map_err(|_| BAD)?;
            if !matches!(&self.event, Event::Text(t) if t.iter().all(u8::is_ascii_whitespace)) {
                return Ok(());
            }
        }
    }

    fn at(&self, ns: &[u8], name: &[u8]) -> bool {
        let Event::Start(tag) = &self.event else {
            return false;
        };
        let (namespace, local) = self.reader.resolver().resolve_element(tag.name());
        namespace == ResolveResult::Bound(Namespace(ns)) && local.into_inner() == name
    }

    fn start(&mut self, allowed: Option<&[u8]>) -> Result<Option<String>> {
        let Event::Start(tag) = &self.event else {
            return Err(BAD);
        };
        let mut value = None;
        for (index, attr) in tag.attributes().enumerate() {
            let attr = attr.map_err(|_| BAD)?;
            let raw = attr.value.as_ref();
            if index >= MAX_ATTRIBUTES
                || raw.is_empty()
                || raw.len() > 1024
                || raw.contains(&b'<')
                || !raw.iter().all(u8::is_ascii_graphic)
            {
                return Err(BAD);
            }
            if attr.key.as_namespace_binding().is_some() {
                continue;
            }
            if Some(attr.key.as_ref()) != allowed || value.is_some() {
                return Err(BAD);
            }
            value = Some(std::str::from_utf8(raw).map_err(|_| BAD)?.to_owned());
        }
        self.advance()?;
        Ok(value)
    }

    fn open(&mut self, ns: &[u8], name: &[u8]) -> Result<()> {
        if !self.at(ns, name) {
            return Err(BAD);
        }
        self.start(None)?;
        Ok(())
    }

    fn close(&mut self) -> Result<()> {
        if !matches!(self.event, Event::End(_)) {
            return Err(BAD);
        }
        self.advance()
    }

    // The caller checks the expanded element name before reading its only attribute.
    fn attribute(&mut self, key: &[u8]) -> Result<String> {
        let value = self.start(Some(key))?.ok_or(BAD)?;
        self.close()?;
        Ok(value)
    }

    fn field(&mut self, name: &[u8]) -> Result<&'a str> {
        self.open(TYPES, name)?;
        let Event::Text(text) = std::mem::replace(&mut self.event, Event::Eof) else {
            return Err(BAD);
        };
        let Cow::Borrowed(raw) = text.into_inner() else {
            return Err(BAD);
        };
        if raw.len() > 64 || !raw.iter().all(u8::is_ascii_graphic) {
            return Err(BAD);
        }
        self.advance()?;
        self.close()?;
        std::str::from_utf8(raw).map_err(|_| BAD)
    }

    fn target(&mut self) -> Result<FolderId> {
        if self.at(TYPES, b"FolderId") {
            self.attribute(b"Id").map(FolderId::Folder)
        } else if self.at(TYPES, b"DistinguishedFolderId") {
            self.attribute(b"Id").map(FolderId::Distinguished)
        } else {
            Err(BAD)
        }
    }

    fn property(&mut self) -> Result<String> {
        if !self.at(TYPES, b"FieldURI") {
            return Err(BAD);
        }
        self.attribute(b"FieldURI")
    }

    fn get(&mut self) -> Result<(FolderId, Action<'a>)> {
        self.open(MESSAGES, b"GetFolder")?;
        self.open(MESSAGES, b"FolderShape")?;
        // Use the same metadata projection as FindFolder and SyncFolderHierarchy.
        let shape = match self.field(b"BaseShape")? {
            "IdOnly" => FolderShape::default(),
            base @ ("Default" | "AllProperties") => FolderShape {
                parent_id: base == "AllProperties",
                folder_class: base == "AllProperties",
                display_name: true,
                total_count: true,
                child_folder_count: true,
                unread_count: true,
            },
            _ => return Err(BAD),
        };
        let action = if self.at(TYPES, b"AdditionalProperties") {
            self.open(TYPES, b"AdditionalProperties")?;
            let action = self.get_properties(shape)?;
            self.close()?; // AdditionalProperties
            action
        } else {
            Action::GetFolder(shape)
        };
        self.close()?; // FolderShape
        self.open(MESSAGES, b"FolderIds")?;
        let id = self.target()?;
        self.close()?;
        Ok((id, action))
    }

    fn get_properties(&mut self, mut shape: FolderShape) -> Result<Action<'a>> {
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let property = self.property()?;
            // Permission reads still require IdOnly and a single selector.
            // The caller requires the closing tag immediately after we return.
            let permissions = seen.is_empty() && shape == FolderShape::default();
            match property.as_str() {
                "folder:EffectiveRights" if permissions => return Ok(Action::EffectiveRights),
                "folder:PermissionSet" if permissions => return Ok(Action::GetPermissions),
                "folder:FolderId" => {}
                "folder:ParentFolderId" => shape.parent_id = true,
                "folder:FolderClass" => shape.folder_class = true,
                "folder:DisplayName" => shape.display_name = true,
                "folder:TotalCount" => shape.total_count = true,
                "folder:ChildFolderCount" => shape.child_folder_count = true,
                "folder:UnreadCount" => shape.unread_count = true,
                _ => return Err(BAD),
            }
            if !seen.insert(property) {
                return Err(BAD);
            }
            if !self.at(TYPES, b"FieldURI") {
                return Ok(Action::GetFolder(shape));
            }
        }
    }

    fn update(&mut self) -> Result<(FolderId, Action<'a>)> {
        self.open(MESSAGES, b"UpdateFolder")?;
        self.open(MESSAGES, b"FolderChanges")?;
        self.open(TYPES, b"FolderChange")?;
        let id = self.target()?;
        self.open(TYPES, b"Updates")?;
        self.open(TYPES, b"SetFolderField")?;
        if self.property()? != "folder:PermissionSet" {
            return Err(BAD);
        }
        let action = if self.at(TYPES, b"CalendarFolder") {
            self.open(TYPES, b"CalendarFolder")?;
            Action::ReplaceCalendar(self.entries(
                b"CalendarPermissions",
                b"CalendarPermission",
                b"CalendarPermissionLevel",
            )?)
        } else {
            self.open(TYPES, b"Folder")?;
            Action::ReplaceFolder(self.entries(
                b"Permissions",
                b"Permission",
                b"PermissionLevel",
            )?)
        };
        self.close()?; // Folder or CalendarFolder
        self.close()?; // SetFolderField
        self.close()?; // Updates
        self.close()?; // FolderChange
        self.close()?; // FolderChanges
        Ok((id, action))
    }

    fn entries(&mut self, list: &[u8], entry: &[u8], level: &[u8]) -> Result<Vec<Permission<'a>>> {
        self.open(TYPES, b"PermissionSet")?;
        self.open(TYPES, list)?;
        let mut entries = Vec::new();
        while self.at(TYPES, entry) {
            if entries.len() >= MAX_ENTRIES {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            self.open(TYPES, entry)?;
            self.open(TYPES, b"UserId")?;
            let user = if self.at(TYPES, b"SID") {
                UserId::Sid(self.field(b"SID")?)
            } else {
                match self.field(b"DistinguishedUser")? {
                    "Default" => UserId::Default,
                    "Anonymous" => UserId::Anonymous,
                    _ => return Err(BAD),
                }
            };
            self.close()?; // UserId
            entries.push(Permission {
                user,
                level: self.field(level)?,
            });
            self.close()?; // Permission or CalendarPermission
        }
        self.close()?; // Permissions or CalendarPermissions
        self.close()?; // PermissionSet
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_projection::{context, REQUEST_ID};
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full, StreamBody};
    use hyper::body::Frame;
    use setjoin_http_wire::ews_folder_perms::{FolderKind, Principal, ReadItems};

    const OWNER: Account<'_> = Account {
        principal: Principal {
            tenant_id: 1,
            user_id: 10,
        },
        sid: "S-1-5-21-1-2-3-1001",
    };
    const USER: Account<'_> = Account {
        principal: Principal {
            tenant_id: 1,
            user_id: 20,
        },
        sid: "S-1-5-21-1-2-3-1002",
    };
    const GET: &str = "<m:GetFolder><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape>\
        <t:AdditionalProperties><t:FieldURI FieldURI='folder:EffectiveRights'/>\
        </t:AdditionalProperties></m:FolderShape><m:FolderIds><t:FolderId Id='target'/>\
        </m:FolderIds></m:GetFolder>";
    const INBOX: &str = "<m:GetFolder><m:FolderShape><t:BaseShape>Default</t:BaseShape>\
        </m:FolderShape><m:FolderIds><t:DistinguishedFolderId Id='inbox'/>\
        </m:FolderIds></m:GetFolder>";
    const ENTRY: &str = "<t:Permission><t:UserId><t:SID>S-1-5-21-1-2-3-1002</t:SID></t:UserId>\
        <t:PermissionLevel>Owner</t:PermissionLevel></t:Permission>";

    fn envelope(op: &str) -> String {
        format!(
            "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
             xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
             xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
             <s:Body>{op}</s:Body></s:Envelope>"
        )
    }

    fn update(entries: &str) -> String {
        envelope(&format!(
            "<m:UpdateFolder><m:FolderChanges><t:FolderChange><t:FolderId Id='target'/>\
             <t:Updates><t:SetFolderField><t:FieldURI FieldURI='folder:PermissionSet'/>\
             <t:Folder><t:PermissionSet><t:Permissions>{entries}</t:Permissions>\
             </t:PermissionSet></t:Folder></t:SetFolderField></t:Updates></t:FolderChange>\
             </m:FolderChanges></m:UpdateFolder>"
        ))
    }

    fn scope(authority: &MailboxAuthority) -> Scope<'_> {
        Scope {
            actor: if authority.is_owner() { 10 } else { 20 },
            mailbox: 71,
            authority,
        }
    }

    fn snapshot<'a>(id: &'a FolderId, caller: Account<'static>) -> Snapshot<'a> {
        Snapshot {
            id,
            caller,
            folder: Folder {
                owner: OWNER.principal,
                mailbox_id: 71,
                kind: FolderKind::Ordinary,
                directory: &[OWNER, USER],
            },
            current: PermissionSet::Folder(&[]),
        }
    }

    fn post(body: impl Into<Bytes>) -> Request<Body> {
        Request::post("/EWS/Exchange.asmx")
            .header(header::CONTENT_TYPE, "Text/XML; Charset=\"UTF-8\"")
            .body(
                Full::new(body.into())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap()
    }

    fn unreadable() -> Request<Body> {
        let mut request = post("");
        let stream = futures_util::stream::poll_fn(|_| panic!("body polled before admission"));
        *request.body_mut() = StreamBody::new(stream).boxed();
        request
    }

    #[tokio::test]
    async fn disabled_then_authentication_before_method_encoding_and_body() {
        for (adapter, status) in [
            (EwsFolderPermsAdapter::default(), StatusCode::NOT_FOUND),
            (
                EwsFolderPermsAdapter { enabled: true },
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let mut request = unreadable();
            *request.method_mut() = Method::GET;
            request
                .headers_mut()
                .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            let reply = adapter
                .handle(
                    request,
                    None,
                    &context(),
                    REQUEST_ID,
                    async |_, _| panic!("unauthenticated lookup"),
                    async |_, _, _| panic!("unauthenticated dispatch"),
                )
                .await;
            assert_eq!(reply.status(), status);
            assert_eq!(
                reply.headers().contains_key(header::WWW_AUTHENTICATE),
                status == StatusCode::UNAUTHORIZED
            );
            assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        }
    }

    async fn refused(request: Request<Body>, expected: StatusCode) {
        let reply = authenticated(
            request,
            &context(),
            REQUEST_ID,
            scope(&MailboxAuthority::Owner),
            async |_| panic!("invalid request reached lookup"),
            async |_, _| panic!("invalid request reached dispatch"),
        )
        .await;
        assert_eq!(reply.status(), expected);
        if expected == StatusCode::METHOD_NOT_ALLOWED {
            assert_eq!(reply.headers()[header::ALLOW], "POST");
        }
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        assert!(reply
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    #[tokio::test]
    async fn rejects_encoded_or_ambiguous_input_before_polling() {
        for value in ["gzip", "identity", ""] {
            let mut request = unreadable();
            request
                .headers_mut()
                .insert(header::CONTENT_ENCODING, HeaderValue::from_static(value));
            refused(request, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
        }
        let mut request = unreadable();
        request
            .headers_mut()
            .append(header::CONTENT_TYPE, HeaderValue::from_static("text/xml"));
        refused(request, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
    }

    #[tokio::test]
    async fn method_precedes_media_checks_without_reading_the_body() {
        for (missing_type, encoded) in [(false, false), (true, false), (true, true)] {
            let mut request = unreadable();
            *request.method_mut() = Method::GET;
            if missing_type {
                request.headers_mut().remove(header::CONTENT_TYPE);
            }
            if encoded {
                request
                    .headers_mut()
                    .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            }
            refused(request, StatusCode::METHOD_NOT_ALLOWED).await;
        }
    }

    #[tokio::test]
    async fn consumes_all_frames_before_lookup() {
        let mut bytes = envelope(GET).into_bytes();
        bytes.resize(ews_soap::MAX_BODY_BYTES, b' ');
        for (last, status) in [
            (
                Ok(Frame::data(Bytes::from_static(b" "))),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (Err("broken stream".into()), BAD),
        ] {
            let mut request = post("");
            let frames = [Ok(Frame::data(Bytes::from(bytes.clone()))), last];
            *request.body_mut() = StreamBody::new(futures_util::stream::iter(frames)).boxed();
            refused(request, status).await;
        }
    }

    #[tokio::test]
    async fn rejects_ambiguous_targets_selectors_overrides_and_trailing_data() {
        for xml in [
            format!("<!DOCTYPE x>{}", envelope(GET)),
            envelope(GET).replace(
                "<s:Body>",
                "<s:Header><t:ExchangeImpersonation/></s:Header><s:Body>",
            ),
            envelope(GET).replace("</m:FolderIds>", "<t:FolderId Id='other'/></m:FolderIds>"),
            envelope(&format!("{GET}{GET}")),
            update(ENTRY).replace("<t:SID>", "<t:SID xmlns:t='urn:other'>"),
            update(ENTRY).replace(
                "</t:UserId>",
                "<t:DistinguishedUser>Default</t:DistinguishedUser></t:UserId>",
            ),
            update(ENTRY).replace(
                "</t:Permission>",
                "<t:CanCreateItems>true</t:CanCreateItems></t:Permission>",
            ),
            update(ENTRY).replace("Owner", "Owner&x;"),
            update(ENTRY) + "trailing",
        ] {
            refused(post(xml), BAD).await;
        }
        refused(
            post(update(&ENTRY.repeat(MAX_ENTRIES + 1))),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
    }

    #[tokio::test]
    async fn ordinary_get_folder_dispatches_the_requested_inbox_shape() {
        let id = FolderId::Distinguished("inbox".into());
        let default = FolderShape {
            display_name: true,
            total_count: true,
            child_folder_count: true,
            unread_count: true,
            ..FolderShape::default()
        };
        let all = FolderShape {
            parent_id: true,
            folder_class: true,
            ..default
        };
        for (base, expected) in [
            ("Default", default),
            ("IdOnly", FolderShape::default()),
            ("AllProperties", all),
        ] {
            let name = if expected.display_name {
                "<t:DisplayName>Inbox</t:DisplayName>"
            } else {
                ""
            };
            let response = envelope(&format!(
                "<m:GetFolderResponse><m:ResponseMessages>\
                 <m:GetFolderResponseMessage ResponseClass='Success'>\
                 <m:ResponseCode>NoError</m:ResponseCode><m:Folders><t:Folder>\
                 <t:FolderId Id='resolved-id'/>{name}</t:Folder></m:Folders>\
                 </m:GetFolderResponseMessage></m:ResponseMessages></m:GetFolderResponse>"
            ));
            let reply = authenticated(
                post(envelope(&INBOX.replace("Default", base))),
                &context(),
                REQUEST_ID,
                scope(&MailboxAuthority::Owner),
                async |target| {
                    assert_eq!(target, &id);
                    Ok(snapshot(&id, OWNER))
                },
                async |target, op| {
                    assert_eq!(target, &id);
                    assert_eq!(op, Operation::GetFolder(expected));
                    Ok(response.clone())
                },
            )
            .await;
            assert_eq!(reply.status(), StatusCode::OK);
            let body = reply.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body.as_ref(), response.as_bytes());
            ews_soap::validate_response(&body, ews_soap::Operation::GetFolder).unwrap();
        }
    }

    #[tokio::test]
    async fn inbox_requires_a_live_snapshot() {
        let reply = authenticated(
            post(envelope(INBOX)),
            &context(),
            REQUEST_ID,
            scope(&MailboxAuthority::Owner),
            async |_| Err(DispatchError::Unavailable),
            async |_, _| panic!("unresolved folder reached dispatch"),
        )
        .await;
        assert_eq!(reply.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn metadata_selectors_require_a_visible_matching_folder() {
        let xml = envelope(&GET.replace(
            "<t:FieldURI FieldURI='folder:EffectiveRights'/>",
            "<t:FieldURI FieldURI='folder:DisplayName'/><t:FieldURI FieldURI='folder:UnreadCount'/>",
        ));
        let (id, action) = decode(xml.as_bytes()).unwrap();
        let send = MailboxAuthority::Delegated([DelegatePermission::SendAs].into());
        let full = MailboxAuthority::Delegated([DelegatePermission::FullAccess].into());
        assert_eq!(
            authorize(scope(&send), &id, snapshot(&id, USER), &action),
            Err(DENIED)
        );
        let other = FolderId::Folder("other".into());
        assert_eq!(
            authorize(scope(&full), &id, snapshot(&other, USER), &action),
            Err(DENIED)
        );
        assert_eq!(
            authorize(scope(&full), &id, snapshot(&id, USER), &action),
            Ok(Operation::GetFolder(FolderShape {
                display_name: true,
                unread_count: true,
                ..FolderShape::default()
            }))
        );
    }

    #[tokio::test]
    async fn invalid_or_mixed_folder_shapes_fail_before_lookup() {
        for xml in [
            INBOX.replace("Default", "Unknown"),
            GET.replace("IdOnly", "AllProperties"),
            GET.replace("folder:EffectiveRights", "item:Subject"),
            GET.replace("<t:FieldURI FieldURI='folder:EffectiveRights'/>", ""),
            GET.replace(
                "<t:FieldURI FieldURI='folder:EffectiveRights'/>",
                "<t:FieldURI FieldURI='folder:DisplayName'/><t:FieldURI FieldURI='folder:DisplayName'/>",
            ),
            GET.replace(
                "</t:AdditionalProperties>",
                "<t:FieldURI FieldURI='folder:DisplayName'/></t:AdditionalProperties>",
            ),
            GET.replace(
                "<t:AdditionalProperties>",
                "<t:AdditionalProperties><t:FieldURI FieldURI='folder:DisplayName'/>",
            ),
        ] {
            refused(post(envelope(&xml)), BAD).await;
        }
    }

    #[tokio::test]
    async fn full_access_preserves_only_explicit_send_grants() {
        let id = FolderId::Folder("target".into());
        for (extra, send_as, send_on_behalf) in [
            (None, false, false),
            (Some(DelegatePermission::SendAs), true, false),
            (Some(DelegatePermission::SendOnBehalf), false, true),
        ] {
            let mut permissions =
                std::collections::BTreeSet::from([DelegatePermission::FullAccess]);
            permissions.extend(extra);
            let authority = MailboxAuthority::Delegated(permissions);
            let reply = authenticated(
                post(envelope(GET)),
                &context(),
                REQUEST_ID,
                scope(&authority),
                async |target| {
                    assert_eq!(target, &id);
                    Ok(snapshot(&id, USER))
                },
                async |target, op| {
                    assert_eq!(target, &id);
                    let Operation::EffectiveRights(rights) = op else {
                        panic!("wrong operation")
                    };
                    assert_eq!(rights.read_items, ReadItems::FullDetails);
                    assert!(!rights.change_permissions);
                    assert_eq!(
                        (rights.send_as, rights.send_on_behalf),
                        (send_as, send_on_behalf)
                    );
                    Ok(envelope("<m:GetFolderResponse/>"))
                },
            )
            .await;
            assert_eq!(reply.status(), StatusCode::OK);
            assert_eq!(
                reply.headers()[header::CONTENT_TYPE],
                "text/xml; charset=utf-8"
            );
            assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(reply.headers()["x-request-id"], REQUEST_ID);
        }
    }

    #[tokio::test]
    async fn neither_full_access_nor_an_owner_label_allows_acl_access() {
        let id = FolderId::Folder("target".into());
        let entries = [Permission {
            user: UserId::Sid(USER.sid),
            level: "Owner",
        }];
        for permissions in [Default::default(), [DelegatePermission::FullAccess].into()] {
            let authority = MailboxAuthority::Delegated(permissions);
            for xml in [
                update(ENTRY),
                envelope(&GET.replace("EffectiveRights", "PermissionSet")),
            ] {
                let reply = authenticated(
                    post(xml),
                    &context(),
                    REQUEST_ID,
                    scope(&authority),
                    async |_| {
                        Ok(Snapshot {
                            current: PermissionSet::Folder(&entries),
                            ..snapshot(&id, USER)
                        })
                    },
                    async |_, _| panic!("delegate reached ACL dispatch"),
                )
                .await;
                assert_eq!(reply.status(), DENIED);
            }
        }
    }

    #[test]
    fn send_alone_cannot_see_a_folder_and_full_access_cannot_mask_invalid_acls() {
        let id = FolderId::Folder("target".into());
        let send = MailboxAuthority::Delegated([DelegatePermission::SendAs].into());
        let full = MailboxAuthority::Delegated([DelegatePermission::FullAccess].into());
        assert_eq!(
            authorize(
                scope(&send),
                &id,
                snapshot(&id, USER),
                &Action::EffectiveRights
            ),
            Err(DENIED)
        );
        let invalid = [Permission {
            user: UserId::Default,
            level: "Owner",
        }];
        let mut target = snapshot(&id, USER);
        target.current = PermissionSet::Folder(&invalid);
        assert_eq!(
            authorize(scope(&full), &id, target, &Action::EffectiveRights),
            Err(DENIED)
        );
        let mut inconsistent = snapshot(&id, USER);
        inconsistent.folder.owner = USER.principal;
        assert_eq!(
            authorize(
                scope(&full),
                &id,
                inconsistent,
                &Action::ReplaceFolder(Vec::new())
            ),
            Err(DENIED)
        );
    }

    #[tokio::test]
    async fn only_dispatches_valid_owner_replacements_and_bounds_replies() {
        let id = FolderId::Folder("target".into());
        let expected = [Permission {
            user: UserId::Sid(USER.sid),
            level: "Owner",
        }];
        for (result, status) in [
            (Err(DispatchError::Forbidden), DENIED),
            (
                Err(DispatchError::Unavailable),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (Ok(String::new()), StatusCode::INTERNAL_SERVER_ERROR),
            (
                Ok("x".repeat(ews_soap::MAX_BODY_BYTES + 1)),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ] {
            let reply = authenticated(
                post(update(ENTRY)),
                &context(),
                REQUEST_ID,
                scope(&MailboxAuthority::Owner),
                async |_| Ok(snapshot(&id, OWNER)),
                async |_, op| {
                    assert_eq!(
                        op,
                        Operation::ReplacePermissions(PermissionSet::Folder(&expected))
                    );
                    result
                },
            )
            .await;
            assert_eq!(reply.status(), status);
            assert!(reply
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty());
        }
    }

    #[test]
    fn verified_owner_must_supply_a_complete_valid_set_for_the_resolved_folder() {
        let xml = update(ENTRY);
        let (id, action) = decode(xml.as_bytes()).unwrap();
        let owner = || scope(&MailboxAuthority::Owner);
        let target = || snapshot(&id, OWNER);
        let expected = [Permission {
            user: UserId::Sid(USER.sid),
            level: "Owner",
        }];
        assert_eq!(
            authorize(owner(), &id, target(), &action),
            Ok(Operation::ReplacePermissions(PermissionSet::Folder(
                &expected
            )))
        );
        assert_eq!(
            authorize(owner(), &id, snapshot(&id, USER), &action),
            Err(DENIED)
        );
        assert_eq!(
            authorize(
                owner(),
                &FolderId::Folder("other".into()),
                target(),
                &action
            ),
            Err(DENIED)
        );
        assert_eq!(
            authorize(
                Scope {
                    mailbox: 72,
                    ..owner()
                },
                &id,
                target(),
                &action
            ),
            Err(DENIED)
        );
        for entries in [
            ENTRY.repeat(2),
            ENTRY.replace("Owner", "SendAs"),
            ENTRY.replace("1002", "9999"),
        ] {
            let xml = update(&entries);
            let (_, invalid) = decode(xml.as_bytes()).unwrap();
            assert_eq!(authorize(owner(), &id, target(), &invalid), Err(DENIED));
        }
    }

    #[test]
    fn calendar_levels_are_bound_to_calendar_folders() {
        let xml = update(ENTRY)
            .replace("t:Folder>", "t:CalendarFolder>")
            .replace("t:Permission", "t:CalendarPermission")
            .replace("CalendarPermissionSet", "PermissionSet")
            .replace("Owner", "FreeBusyTimeOnly");
        let (id, action) = decode(xml.as_bytes()).unwrap();
        let mut target = snapshot(&id, OWNER);
        let owner = || scope(&MailboxAuthority::Owner);
        assert_eq!(
            authorize(owner(), &id, snapshot(&id, OWNER), &action),
            Err(DENIED)
        );
        target.folder.kind = FolderKind::Calendar;
        target.current = PermissionSet::Calendar(&[]);
        assert!(matches!(
            authorize(owner(), &id, target, &action),
            Ok(Operation::ReplacePermissions(PermissionSet::Calendar([
                Permission {
                    level: "FreeBusyTimeOnly",
                    ..
                }
            ])))
        ));
    }
}
