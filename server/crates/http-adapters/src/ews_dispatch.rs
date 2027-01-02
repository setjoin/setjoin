//! Opt-in dispatch for the mailbox EWS endpoint. The host supplies a sealed
//! principal and independently resolves live authority for this request.
#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode};
use setjoin_authz::principals::{MailboxAuthority, MailboxPrincipal, MutateCapability};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::{Generation, MailboxId};
use setjoin_http_wire::{
    ews_batch_item_ops as items,
    ews_conversation::FolderId,
    ews_create_item::{self as item, ItemId},
    ews_delegate_ops as delegates,
    ews_dispatch::{self as wire, GetItemBatch, GetItemResult, Operation, Route},
    ews_soap, input, response,
};
use setjoin_identity::saml_acs::xml as bounded_xml;

use crate::ews_batch_item_ops_adapter as batch;
use crate::ews_delegate_ops_adapter as delegate;
use crate::ews_folder_perms_adapter as folder;
use crate::ews_handler::{authorize_operation, finish, read_operation, refusal, Refusal, Target};
use crate::ews_oof_adapter::{DispatchError, EwsOofAdapter, EwsRequest};
use crate::ews_streaming_notify_adapter as streaming;
use crate::{Body, RequestContext};

/// Trusted directory binding for the session's target account. The actor
/// can be a delegate, so the actor ID is never used as the mailbox ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MailboxScope {
    pub tenant_id: i64,
    pub mailbox: MailboxId,
}

/// Request-scoped host operations. Validate all targets against the principal,
/// recheck live authority inside each transaction and revoke open subscriptions
/// on loss of access. Only confirmed commits may produce successful mutations.
pub trait EwsHost: Sync {
    /// Resolve from authenticated session and directory state, never SOAP.
    fn mailbox_scope(&self, principal: &MailboxPrincipal) -> Option<MailboxScope>;

    /// Return None for a revoked session, lost access or failed lookup. Resolve
    /// this independently of both the submitted XML and the original grant.
    fn current_authority(
        &self,
        principal: &MailboxPrincipal,
    ) -> impl Future<Output = Option<AuthorityKey>> + Send;

    /// Opt in only when read can preflight every ID and return one ordered
    /// GetItemResponseMessage per input from a single mailbox snapshot.
    /// Older hosts continue to receive individual GetItem requests.
    fn supports_get_item_batch(&self) -> bool {
        false
    }

    /// Validate read fields and signed cursors for this account.
    /// ResolveNames must apply the caller's live tenant and address book policy.
    fn read(
        &self,
        principal: &MailboxPrincipal,
        operation: Operation,
        body: Vec<u8>,
    ) -> impl Future<Output = Response<Body>> + Send;

    fn lookup_batch(
        &self,
        cap: &MutateCapability,
        request: &items::Request,
    ) -> impl Future<Output = Result<batch::Snapshot, DispatchError>> + Send;
    /// Return one outcome per action in order. UpdateItem needs the committed
    /// identities and ChangeKeys, including for successful no-ops.
    fn execute_batch(
        &self,
        cap: &MutateCapability,
        actions: &[items::Mutation<'_>],
    ) -> impl Future<Output = Result<batch::BatchResults, DispatchError>> + Send;

    /// Verified tenant identity and directory row for the same principal.
    fn delegate_scope(
        &self,
        principal: &MailboxPrincipal,
    ) -> Option<(delegates::Principal, delegates::Mailbox<'_>)>;
    fn delegate(
        &self,
        principal: &MailboxPrincipal,
        request: &delegates::AuthorizedRequest<'_>,
    ) -> impl Future<Output = Result<delegate::Outcome, DispatchError>> + Send;

    fn resolve_folder<'a>(
        &'a self,
        principal: &MailboxPrincipal,
        id: &FolderId,
    ) -> impl Future<Output = Result<folder::Snapshot<'a>, DispatchError>> + Send;
    fn folder(
        &self,
        principal: &MailboxPrincipal,
        id: &FolderId,
        operation: folder::Operation<'_>,
    ) -> impl Future<Output = Result<String, DispatchError>> + Send;

    /// For CreateItem and SendItem return one wire receipt per input.
    /// Each saved draft needs its own committed ID and ChangeKey.
    fn oof(
        &self,
        principal: &MailboxPrincipal,
        request: EwsRequest<'_>,
    ) -> impl Future<Output = Result<String, DispatchError>> + Send;
    fn subscription(
        &self,
        principal: &MailboxPrincipal,
        id: &str,
    ) -> impl Future<Output = Result<Arc<streaming::Subscription>, streaming::LookupError>> + Send;
}

#[derive(Default)]
pub struct EwsDispatchService {
    pub enabled: bool,
}

impl EwsDispatchService {
    pub async fn handle(
        &self,
        request: Request<Body>,
        principal: Option<&MailboxPrincipal>,
        ctx: &RequestContext,
        request_id: &str,
        host: &impl EwsHost,
    ) -> Response<Body> {
        let binding = principal.map(|p| {
            (
                p,
                p.authority(),
                AuthorityKey {
                    actor: p.actor(),
                    scope: ResourceScope::Mailbox(p.mailbox()),
                    generation: p.generation(),
                },
            )
        });
        self.dispatch(
            request,
            ctx,
            request_id,
            binding,
            |p| async move {
                let key = host.current_authority(p).await?;
                Some((key, host.mailbox_scope(p)))
            },
            |p, scope, op, request| call_adapter(op, request, p, scope, ctx, request_id, host),
        )
        .await
    }

    // Keep the sealed principal attached to the key across the body read.
    async fn dispatch<P: Copy, Check, Run>(
        &self,
        mut request: Request<Body>,
        ctx: &RequestContext,
        request_id: &str,
        binding: Option<(P, &MailboxAuthority, AuthorityKey)>,
        current: impl Fn(P) -> Check,
        run: impl FnOnce(P, MailboxScope, Target, Request<Vec<u8>>) -> Run,
    ) -> Response<Body>
    where
        Check: Future<Output = Option<(AuthorityKey, Option<MailboxScope>)>>,
        Run: Future<Output = Response<Body>>,
    {
        let result = async {
            if !self.enabled
                || !request
                    .uri()
                    .path()
                    .eq_ignore_ascii_case("/EWS/Exchange.asmx")
            {
                return Err(Refusal::Status(StatusCode::NOT_FOUND));
            }
            let (principal, authority, key) = binding.ok_or(StatusCode::UNAUTHORIZED)?;
            let check = async || {
                if key.generation == Generation(0)
                    || !matches!(key.scope, ResourceScope::Mailbox(_))
                {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                let (live, scope) = current(principal).await.ok_or(StatusCode::UNAUTHORIZED)?;
                key.check_current(live)
                    .map_err(|_| StatusCode::UNAUTHORIZED)?;
                let scope = scope.ok_or(StatusCode::FORBIDDEN)?;
                if scope.tenant_id <= 0 || key.scope != ResourceScope::Mailbox(scope.mailbox) {
                    return Err(StatusCode::FORBIDDEN);
                }
                Ok(scope)
            };
            let scope = check().await?;
            let (operation, body) = read_operation(&mut request).await?;
            if check().await? != scope {
                return Err(Refusal::Status(StatusCode::FORBIDDEN));
            }
            let target = authorize_operation(authority, operation, &body)?;
            let reply = run(principal, scope, target, request.map(|_| body)).await;
            Ok(finish(operation, reply, ctx, request_id).await)
        }
        .await;

        let mut reply = match result {
            Ok(reply) => reply,
            Err(reason) => refusal(reason, ctx, request_id),
        };
        if reply.status() == StatusCode::UNAUTHORIZED {
            reply.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(
                    "Negotiate, Basic realm=\"mailserver\", Bearer realm=\"mailserver\"",
                ),
            );
        }
        reply
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        reply
    }
}

// Only the streaming adapter produces validated SOAP frames lazily.
// Keep this marker private so an arbitrary host response cannot bypass checks.
#[derive(Clone)]
pub(super) struct NotificationStream(());

const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const MESSAGES: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
const TYPES: &str = "http://schemas.microsoft.com/exchange/services/2006/types";

// Keep the host's original envelope, including version headers and namespace
// bindings. Only the direct ItemIds children of the admitted operation vary.
fn get_item_ranges(body: &[u8]) -> Option<Vec<std::ops::Range<usize>>> {
    let doc = bounded_xml::parse(std::str::from_utf8(body).ok()?).ok()?;
    let ids = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name((SOAP, "Body")))?
        .first_element_child()?
        .children()
        .find(|n| n.has_tag_name((MESSAGES, "ItemIds")))?;
    Some(
        ids.children()
            .filter(|n| n.is_element())
            .map(|n| n.range())
            .collect(),
    )
}

#[derive(Debug, Eq, PartialEq)]
enum ItemRead {
    Found(ItemId),
    Message(ItemId),
    NotFound,
    Stale,
    AccessDenied,
}

fn get_item_results(bytes: &[u8], requested: &[ItemId]) -> Option<Vec<ItemRead>> {
    let receipts = item_receipts(bytes, Operation::GetItem, requested.len())?;
    let reads = receipts
        .into_iter()
        .zip(requested)
        .map(|(receipt, requested)| {
            let matches = |id: &ItemId| {
                id.id == requested.id
                    && (requested.change_key.is_none() || id.change_key == requested.change_key)
            };
            match receipt {
                ItemReceipt::Item(id) if matches(&id) => Some(ItemRead::Found(id)),
                ItemReceipt::Message(id) if matches(&id) => Some(ItemRead::Message(id)),
                ItemReceipt::Error(code) => match code.as_str() {
                    "ErrorItemNotFound" => Some(ItemRead::NotFound),
                    "ErrorInvalidChangeKey" if requested.change_key.is_some() => {
                        Some(ItemRead::Stale)
                    }
                    "ErrorAccessDenied" => Some(ItemRead::AccessDenied),
                    _ => None,
                },
                _ => None,
            }
        })
        .collect::<Option<Vec<_>>>()?;
    if reads.len() == 1 {
        return Some(reads);
    }
    // One host reply represents one snapshot. A stale key can differ by
    // position, but there is only one current result for each item.
    let mut current = std::collections::BTreeMap::new();
    for (id, read) in requested.iter().zip(&reads) {
        if *read != ItemRead::Stale && current.insert(&id.id, read).is_some_and(|old| old != read) {
            return None;
        }
    }
    for (id, read) in requested.iter().zip(&reads) {
        if *read != ItemRead::Stale {
            continue;
        }
        match current.get(&id.id) {
            None => {}
            Some(ItemRead::Found(item) | ItemRead::Message(item))
                if item.change_key != id.change_key => {}
            _ => return None,
        }
    }
    Some(reads)
}

enum ItemReceipt {
    Item(ItemId),
    Message(ItemId),
    Sent,
    Error(String),
}

// Require exactly one result per position. CreateItem uses an empty Items
// container for sends and errors. SendItem omits the container entirely.
fn item_receipts(bytes: &[u8], operation: Operation, count: usize) -> Option<Vec<ItemReceipt>> {
    ews_soap::validate_response(bytes, operation).ok()?;
    let doc = bounded_xml::parse(std::str::from_utf8(bytes).ok()?).ok()?;
    let response = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name((SOAP, "Body")))?
        .first_element_child()?;
    let messages = response.first_element_child()?;
    if response.descendants().any(|node| {
        node.is_text()
            && !node.text().unwrap_or_default().trim_ascii().is_empty()
            && !node.parent().is_some_and(|field| {
                field.has_tag_name((MESSAGES, "MessageText"))
                    || field.has_tag_name((MESSAGES, "ResponseCode"))
            })
    }) || response.attributes().next().is_some()
        || !messages.has_tag_name((MESSAGES, "ResponseMessages"))
        || messages.attributes().next().is_some()
        || messages.next_sibling_element().is_some()
    {
        return None;
    }
    let mut entries = messages.children().filter(|n| n.is_element());
    let name = format!("{}ResponseMessage", operation.name());
    let mut receipts = Vec::with_capacity(count);
    for _ in 0..count {
        let message = entries.next()?;
        if !message.has_tag_name((MESSAGES, name.as_str())) || message.attributes().len() != 1 {
            return None;
        }
        let mut fields = message.children().filter(|n| n.is_element());
        let mut code = fields.next()?;
        if code.has_tag_name((MESSAGES, "MessageText"))
            && code.first_element_child().is_none()
            && code.attributes().next().is_none()
        {
            code = fields.next()?;
        }
        if !code.has_tag_name((MESSAGES, "ResponseCode"))
            || code.attributes().next().is_some()
            || code.first_element_child().is_some()
        {
            return None;
        }
        let mut payload = fields.next();
        if fields.next().is_some() {
            return None;
        }
        if operation == Operation::CreateItem {
            let items = payload?;
            if !items.has_tag_name((MESSAGES, "Items")) || items.attributes().next().is_some() {
                return None;
            }
            if items.first_element_child().is_none() {
                payload = None;
            }
        }
        let receipt = match (message.attribute("ResponseClass")?, code.text()?, payload) {
            ("Error", value, None)
                if value.starts_with("Error")
                    && (6..=256).contains(&value.len())
                    && value.bytes().all(|b| b.is_ascii_alphanumeric()) =>
            {
                ItemReceipt::Error(value.to_owned())
            }
            ("Success", "NoError", None) if operation != Operation::GetItem => ItemReceipt::Sent,
            ("Success", "NoError", Some(items)) => {
                let item = items.first_element_child()?;
                let id = item.first_element_child()?;
                if !items.has_tag_name((MESSAGES, "Items"))
                    || items.attributes().next().is_some()
                    || !(item.has_tag_name((TYPES, "Message"))
                        || item.has_tag_name((TYPES, "Item")))
                    || item.attributes().next().is_some()
                    || item.next_sibling_element().is_some()
                    || !id.has_tag_name((TYPES, "ItemId"))
                    || id
                        .attributes()
                        .any(|a| a.namespace().is_some() || !matches!(a.name(), "Id" | "ChangeKey"))
                    || id.next_sibling_element().is_some()
                    || id.first_child().is_some()
                {
                    return None;
                }
                let value = id.attribute("Id")?;
                let change_key = id.attribute("ChangeKey");
                let invalid = |v: &str| {
                    !(1..=1024).contains(&v.len())
                        || v.chars().any(|c| c.is_control() || c.is_whitespace())
                };
                if invalid(value) || change_key.is_some_and(invalid) {
                    return None;
                }
                let returned = ItemId {
                    id: value.to_owned(),
                    change_key: change_key.map(str::to_owned),
                };
                if item.has_tag_name((TYPES, "Message")) {
                    ItemReceipt::Message(returned)
                } else {
                    ItemReceipt::Item(returned)
                }
            }
            _ => return None,
        };
        receipts.push(receipt);
    }
    entries.next().is_none().then_some(receipts)
}

fn encode_get_items(call: &GetItemBatch, reads: &[ItemRead]) -> Option<String> {
    let results: Vec<_> = reads
        .iter()
        .map(|read| match read {
            ItemRead::Found(id) => GetItemResult::Found(id),
            ItemRead::Message(id) => GetItemResult::Message(id),
            ItemRead::NotFound => GetItemResult::NotFound,
            ItemRead::Stale => GetItemResult::InvalidChangeKey,
            ItemRead::AccessDenied => GetItemResult::AccessDenied,
        })
        .collect();
    call.encode_response(&results).ok()
}

async fn get_items<F: Future<Output = Response<Body>>>(
    body: Vec<u8>,
    supports_batch: bool,
    ctx: &RequestContext,
    request_id: &str,
    read: impl Fn(Vec<u8>) -> F,
) -> Response<Body> {
    let result = async {
        let schema = StatusCode::UNPROCESSABLE_ENTITY;
        let internal = StatusCode::INTERNAL_SERVER_ERROR;
        let ranges = get_item_ranges(&body).ok_or(schema)?;
        if ranges.len() == 1 {
            // Single-item hosts can also support projections beyond IdOnly.
            return Ok(read(body).await);
        }
        let call = GetItemBatch::decode(&body).map_err(|_| schema)?;
        let item_ids = call.ids();
        if ranges.len() != item_ids.len() {
            return Err(schema);
        }
        let prefix = body
            .get(..ranges.first().ok_or(schema)?.start)
            .ok_or(schema)?;
        let suffix = body.get(ranges.last().ok_or(schema)?.end..).ok_or(schema)?;
        // Send the complete original envelope to a batch-capable host. Only
        // legacy readers need a reconstruction for each individual position.
        let width = if supports_batch { item_ids.len() } else { 1 };
        let mut reads = Vec::with_capacity(item_ids.len());
        let mut remaining = wire::MAX_BODY_BYTES;
        for (requested, group) in item_ids.chunks(width).zip(ranges.chunks(width)) {
            let range = group.first().ok_or(schema)?.start..group.last().ok_or(schema)?.end;
            let request = [prefix, body.get(range).ok_or(schema)?, suffix].concat();
            let reply = read(request).await;
            match reply.status() {
                StatusCode::OK => {}
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return Err(reply.status()),
                // finish validates and preserves bounded operation errors.
                _ => return Ok(reply.map(|body| Limited::new(body, remaining).boxed())),
            }
            let bytes = input::read_body(&mut Request::new(reply.into_body()), remaining)
                .await
                .map_err(|_| internal)?;
            remaining -= bytes.len();
            reads.extend(get_item_results(&bytes, requested).ok_or(internal)?);
        }
        let xml = encode_get_items(&call, &reads).ok_or(internal)?;
        Ok(response::plain_response(
            xml,
            StatusCode::OK,
            ctx.identity.proto,
            request_id,
        ))
    }
    .await;
    result.unwrap_or_else(|status| response::empty_response(status, ctx.identity.proto, request_id))
}

// Retain only the authorized disposition and count across the host call.
#[derive(Clone, Copy)]
enum ItemWrite {
    Create(item::MessageDisposition, usize),
    Send(usize),
}

impl ItemWrite {
    fn validate(self, xml: &str) -> Option<()> {
        let (operation, count, saving) = match self {
            Self::Create(disposition, count) => (
                Operation::CreateItem,
                count,
                disposition == item::MessageDisposition::SaveOnly,
            ),
            Self::Send(count) => (Operation::SendItem, count, false),
        };
        let receipts = item_receipts(xml.as_bytes(), operation, count)?;
        let mut saved = std::collections::BTreeSet::new();
        for receipt in &receipts {
            match receipt {
                ItemReceipt::Error(_) => {}
                ItemReceipt::Sent if !saving => {}
                ItemReceipt::Message(id)
                    if saving && id.change_key.is_some() && saved.insert(&id.id) => {}
                _ => return None,
            }
        }
        Some(())
    }
}

async fn call_adapter(
    target: Target,
    request: Request<Vec<u8>>,
    principal: &MailboxPrincipal,
    scope: MailboxScope,
    ctx: &RequestContext,
    request_id: &str,
    host: &impl EwsHost,
) -> Response<Body> {
    let operation = match target {
        Target::Adapter(operation) => operation,
        Target::Decoded(request) => {
            let write = match &request {
                EwsRequest::CreateItem(item::Request::CreateItem {
                    disposition,
                    messages,
                    ..
                }) => Some(ItemWrite::Create(*disposition, messages.len())),
                EwsRequest::CreateItem(item::Request::SendItem { item_ids, .. }) => {
                    Some(ItemWrite::Send(item_ids.len()))
                }
                _ => None,
            };
            return match host.oof(principal, request).await {
                Ok(xml) if write.is_some_and(|op| op.validate(&xml).is_none()) => {
                    response::empty_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        ctx.identity.proto,
                        request_id,
                    )
                }
                Ok(xml) => {
                    response::plain_response(xml, StatusCode::OK, ctx.identity.proto, request_id)
                }
                Err(error) => {
                    let status = match error {
                        DispatchError::Forbidden => StatusCode::FORBIDDEN,
                        DispatchError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
                        DispatchError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
                    };
                    response::empty_response(status, ctx.identity.proto, request_id)
                }
            };
        }
    };
    let admitted = Some(principal);
    // Only the dedicated adapters need to replay the bounded HTTP entity.
    let replay = |request: Request<Vec<u8>>| -> Request<Body> {
        request.map(|body| {
            Full::new(Bytes::from(body))
                .map_err(|never| match never {})
                .boxed()
        })
    };
    match operation.route() {
        Route::Read if operation == Operation::GetItem => {
            get_items(
                request.into_body(),
                host.supports_get_item_batch(),
                ctx,
                request_id,
                |body| host.read(principal, operation, body),
            )
            .await
        }
        Route::Read => host.read(principal, operation, request.into_body()).await,
        Route::Batch => {
            batch::EwsBatchItemOpsAdapter { enabled: true }
                .handle(
                    replay(request),
                    admitted,
                    ctx,
                    request_id,
                    async |cap, op| host.lookup_batch(cap, op).await,
                    async |cap, actions| host.execute_batch(cap, actions).await,
                )
                .await
        }
        Route::Delegate => {
            let Some((caller, mailbox)) =
                host.delegate_scope(principal).filter(|(caller, mailbox)| {
                    caller.tenant_id == scope.tenant_id
                        && mailbox.owner.tenant_id == scope.tenant_id
                        && mailbox.mailbox_id == scope.mailbox.get()
                })
            else {
                return response::empty_response(
                    StatusCode::FORBIDDEN,
                    ctx.identity.proto,
                    request_id,
                );
            };
            delegate::EwsDelegateOpsAdapter { enabled: true }
                .handle(
                    replay(request),
                    Some(delegate::Admission {
                        principal,
                        caller,
                        mailbox,
                    }),
                    ctx,
                    request_id,
                    async |p, op| host.delegate(p, op).await,
                )
                .await
        }
        Route::Folder => {
            folder::EwsFolderPermsAdapter { enabled: true }
                .handle(
                    replay(request),
                    admitted,
                    ctx,
                    request_id,
                    async |p, id| {
                        let snapshot = host.resolve_folder(p, id).await?;
                        if snapshot.caller.principal.tenant_id != scope.tenant_id
                            || snapshot.folder.owner.tenant_id != scope.tenant_id
                        {
                            return Err(DispatchError::Forbidden);
                        }
                        Ok(snapshot)
                    },
                    async |p, id, op| host.folder(p, id, op).await,
                )
                .await
        }
        Route::Oof => {
            EwsOofAdapter { enabled: true }
                .handle(replay(request), admitted, ctx, request_id, async |p, op| {
                    host.oof(p, op).await
                })
                .await
        }
        Route::Streaming => {
            let mut reply = streaming::EwsStreamingNotifyAdapter { enabled: true }
                .handle(
                    replay(request),
                    admitted,
                    ctx,
                    request_id,
                    async |p, ids| {
                        let mut handles = Vec::with_capacity(ids.len());
                        for &id in ids {
                            handles.push(host.subscription(p, id).await?);
                        }
                        Ok(handles)
                    },
                )
                .await;
            if reply.status() == StatusCode::OK {
                reply.extensions_mut().insert(NotificationStream(()));
            }
            reply
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ews_handler::tests::{sample, success};
    use crate::response_projection::{context, REQUEST_ID};
    use crate::BoxError;
    use futures_util::stream;
    use http_body_util::StreamBody;
    use hyper::body::Frame;
    use hyper::Method;
    use setjoin_authz::principals::DelegatePermission;
    use setjoin_contracts::ids::ActorId;
    use setjoin_http_wire::{ews_dispatch, ews_soap};
    use std::cell::Cell;

    const INVALID: (StatusCode, Option<&str>) =
        (StatusCode::BAD_REQUEST, Some("ErrorInvalidRequest"));
    const SCHEMA: (StatusCode, Option<&str>) =
        (StatusCode::BAD_REQUEST, Some("ErrorSchemaValidation"));
    const DENIED: (StatusCode, Option<&str>) = (StatusCode::FORBIDDEN, Some("ErrorAccessDenied"));
    const SERVICE: EwsDispatchService = EwsDispatchService { enabled: true };
    const ROUTES: &[(&str, Route)] = &[
        ("FindFolder", Route::Read),
        ("FindItem", Route::Read),
        ("GetItem", Route::Read),
        ("SyncFolderHierarchy", Route::Read),
        ("SyncFolderItems", Route::Read),
        ("ResolveNames", Route::Read),
        ("GetUserAvailabilityRequest", Route::Oof),
        ("GetUserAvailability", Route::Oof),
        ("MoveItem", Route::Batch),
        ("CopyItem", Route::Batch),
        ("DeleteItem", Route::Batch),
        ("UpdateItem", Route::Batch),
        ("GetDelegate", Route::Delegate),
        ("AddDelegate", Route::Delegate),
        ("UpdateDelegate", Route::Delegate),
        ("RemoveDelegate", Route::Delegate),
        ("GetFolder", Route::Folder),
        ("UpdateFolder", Route::Folder),
        ("GetUserOofSettings", Route::Oof),
        ("GetUserOofSettingsRequest", Route::Oof),
        ("SetUserOofSettings", Route::Oof),
        ("SetUserOofSettingsRequest", Route::Oof),
        ("FindConversation", Route::Oof),
        ("GetConversationItems", Route::Oof),
        ("CreateItem", Route::Oof),
        ("SendItem", Route::Oof),
        ("Subscribe", Route::Oof),
        ("Unsubscribe", Route::Oof),
        ("GetEvents", Route::Oof),
        ("GetStreamingEvents", Route::Streaming),
    ];

    fn account() -> Result<(AuthorityKey, MailboxScope), BoxError> {
        let mailbox = MailboxId::new(11).map_err(|_| "invalid mailbox fixture")?;
        let key = AuthorityKey {
            actor: ActorId::new(7).map_err(|_| "invalid actor fixture")?,
            scope: ResourceScope::Mailbox(mailbox),
            generation: Generation(5),
        };
        Ok((
            key,
            MailboxScope {
                tenant_id: 3,
                mailbox,
            },
        ))
    }

    fn soap(name: &str) -> String {
        format!(
            "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
            xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages'>\
            <s:Header/><s:Body><m:{name}/></s:Body></s:Envelope>"
        )
    }

    fn post(body: impl Into<Bytes>) -> Request<Body> {
        let mut request = Request::new(
            Full::new(body.into())
                .map_err(|never| match never {})
                .boxed(),
        );
        *request.uri_mut() = hyper::Uri::from_static("/EWS/Exchange.asmx");
        *request.method_mut() = Method::POST;
        request.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/xml; charset=utf-8"),
        );
        request
            .headers_mut()
            .insert("SOAPAction", HeaderValue::from_static("DeleteItem"));
        request
    }

    fn unreadable() -> Request<Body> {
        let frames = stream::poll_fn::<Result<Frame<Bytes>, BoxError>, _>(|_| {
            panic!("unexpected body poll")
        });
        let mut request = post("");
        *request.body_mut() = StreamBody::new(frames).boxed();
        request
    }

    fn check(reply: &Response<Body>, expected: StatusCode) {
        assert_eq!(reply.status(), expected);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        if expected == StatusCode::UNAUTHORIZED {
            assert_eq!(
                reply.headers()[header::WWW_AUTHENTICATE],
                r#"Negotiate, Basic realm="mailserver", Bearer realm="mailserver""#
            );
        } else {
            assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
        }
    }

    async fn never(_: (), _: MailboxScope, _: Target, _: Request<Vec<u8>>) -> Response<Body> {
        Response::new(Body::default())
    }

    async fn refused(
        request: Request<Body>,
        (status, code): (StatusCode, Option<&str>),
    ) -> Result<(), BoxError> {
        let (key, scope) = account()?;
        let reply = SERVICE
            .dispatch(
                request,
                &context(),
                REQUEST_ID,
                Some(((), &MailboxAuthority::Owner, key)),
                async |_| Some((key, Some(scope))),
                never,
            )
            .await;
        check(&reply, status);
        let body = reply.into_body().collect().await?.to_bytes();
        let xml = std::str::from_utf8(&body)?;
        let Some(code) = code else {
            assert!(body.is_empty());
            return Ok(());
        };
        assert!(xml.contains("<s:Fault>"));
        assert!(xml.contains(&format!("<e:ResponseCode>{code}</e:ResponseCode>")));
        assert!(!xml.contains("NoError"));
        Ok(())
    }

    // Exercise admission and the final SOAP/HTTP status checks with the
    // same host read boundary as call_adapter, without minting credentials.
    async fn dispatch_get_item(
        xml: String,
        read: impl Fn(Vec<u8>) -> Response<Body>,
    ) -> Result<Response<Body>, BoxError> {
        dispatch_get_item_mode(xml, false, read).await
    }

    async fn dispatch_get_item_mode(
        xml: String,
        supports_batch: bool,
        read: impl Fn(Vec<u8>) -> Response<Body>,
    ) -> Result<Response<Body>, BoxError> {
        let (key, scope) = account()?;
        let ctx = context();
        Ok(SERVICE
            .dispatch(
                post(xml),
                &ctx,
                REQUEST_ID,
                Some(((), &MailboxAuthority::Owner, key)),
                async |_| Some((key, Some(scope))),
                async |_, binding, target, request| {
                    assert_eq!(binding, scope);
                    assert!(matches!(target, Target::Adapter(Operation::GetItem)));
                    get_items(
                        request.into_body(),
                        supports_batch,
                        &ctx,
                        REQUEST_ID,
                        |body| std::future::ready(read(body)),
                    )
                    .await
                },
            )
            .await)
    }

    #[tokio::test]
    async fn get_item_preserves_batch_positions_and_host_change_keys() -> Result<(), BoxError> {
        let ids = [
            "<t:ItemId Id='1'/>",
            "<t:ItemId Id='2'/>",
            "<t:ItemId Id='1' ChangeKey='old'/>",
            "<t:ItemId Id='3'/>",
            "<t:ItemId Id='4'/>",
            "<t:ItemId Id='1' ChangeKey='1-9'/>",
            "<t:ItemId Id='1'/>",
        ];
        let codes = [
            "NoError",
            "ErrorItemNotFound",
            "ErrorInvalidChangeKey",
            "ErrorAccessDenied",
            "NoError",
            "NoError",
            "NoError",
        ];
        let request = |list: &str| {
            sample("GetItem")
            .replace("<t:ItemId Id='a'/>", list)
            .replace("<s:Body ", &format!(
                "<s:Header><t:RequestServerVersion xmlns:t='{TYPES}' Version='Exchange2016'/></s:Header><s:Body "
            ))
        };
        let position = Cell::new(0usize);
        let read = |bytes: Vec<u8>| {
            let index = position.get();
            assert_eq!(bytes, request(ids[index]).as_bytes());
            position.set(index + 1);
            let detail = (index == 1).then_some("host detail");
            let mut xml =
                ews_soap::response_envelope(Operation::GetItem, codes[index], detail).unwrap();
            if codes[index] == "NoError" {
                let id = if index == 4 { "4" } else { "1" };
                xml = xml.replace(
                    "</m:GetItemResponseMessage>",
                    &format!(
                        "<m:Items><t:Message><t:ItemId Id='{id}' ChangeKey='{id}-9'/>\
                         </t:Message></m:Items></m:GetItemResponseMessage>"
                    ),
                );
            }
            response::plain_response(xml, StatusCode::OK, "https", REQUEST_ID)
        };
        let reply = dispatch_get_item(request(&ids.concat()), read).await?;
        assert_eq!(position.get(), ids.len());
        check(&reply, StatusCode::OK);
        let bytes = reply.into_body().collect().await?.to_bytes();
        let xml = std::str::from_utf8(&bytes)?;
        assert!(!xml.contains("host detail"));
        let messages: Vec<_> = xml.split("<m:GetItemResponseMessage ").skip(1).collect();
        assert_eq!(messages.len(), ids.len());
        for (message, code) in messages.iter().zip(codes) {
            assert!(message.contains(&format!("<m:ResponseCode>{code}</m:ResponseCode>")));
            assert_eq!(message.contains("<m:Items>"), code == "NoError");
        }
        assert!(messages[0].contains(r#"<t:ItemId Id="1" ChangeKey="1-9"/>"#));
        assert!(messages[0].contains("<t:Message>"));
        assert!(messages[4].contains(r#"<t:ItemId Id="4" ChangeKey="4-9"/>"#));
        assert_eq!(
            xml.matches(r#"<t:ItemId Id="1" ChangeKey="1-9"/>"#).count(),
            3
        );
        Ok(())
    }

    fn get_item_reply(messages: &str) -> String {
        soap("GetItemResponse").replace(
            "<m:GetItemResponse/>",
            &format!(
                "<m:GetItemResponse xmlns:t='{TYPES}'><m:ResponseMessages>{messages}\
             </m:ResponseMessages></m:GetItemResponse>"
            ),
        )
    }

    const FOUND: &str = "<m:GetItemResponseMessage ResponseClass='Success'>\
        <m:ResponseCode>NoError</m:ResponseCode><m:Items><t:Message>\
        <t:ItemId Id='a' ChangeKey='v1'/></t:Message></m:Items></m:GetItemResponseMessage>";
    const MISSING: &str = "<m:GetItemResponseMessage ResponseClass='Error'>\
        <m:ResponseCode>ErrorItemNotFound</m:ResponseCode></m:GetItemResponseMessage>";

    #[tokio::test]
    async fn get_item_one_snapshot_keeps_mixed_types_repetitions_and_keys() -> Result<(), BoxError>
    {
        let request = sample("GetItem").replace(
            "<t:ItemId Id='a'/>",
            "<t:ItemId Id='a'/> <t:ItemId Id='é'/> <t:ItemId Id='a' ChangeKey='v0'/>\
             <t:ItemId Id='b'/> <t:ItemId Id='a' ChangeKey='v1'/> <t:ItemId Id='é'/>",
        );
        let stale = MISSING.replace("ErrorItemNotFound", "ErrorInvalidChangeKey");
        let item = FOUND
            .replace("t:Message", "t:Item")
            .replace("Id='a'", "Id='b'");
        let xml = get_item_reply(&format!("{FOUND}{MISSING}{stale}{item}{FOUND}{MISSING}"));
        let calls = Cell::new(0);
        let reply = dispatch_get_item_mode(request.clone(), true, |body| {
            calls.set(calls.get() + 1);
            assert_eq!(body, request.as_bytes());
            response::plain_response(xml.clone(), StatusCode::OK, "https", REQUEST_ID)
        })
        .await?;
        check(&reply, StatusCode::OK);
        assert_eq!(calls.get(), 1);
        let bytes = reply.into_body().collect().await?.to_bytes();
        let messages: Vec<_> = std::str::from_utf8(&bytes)?
            .split("<m:GetItemResponseMessage ")
            .skip(1)
            .collect();
        assert_eq!(messages.len(), 6);
        for (message, expected) in messages.iter().zip([
            r#"<t:Message><t:ItemId Id="a" ChangeKey="v1"/></t:Message>"#,
            "ErrorItemNotFound",
            "ErrorInvalidChangeKey",
            r#"<t:Item><t:ItemId Id="b" ChangeKey="v1"/></t:Item>"#,
            r#"<t:Message><t:ItemId Id="a" ChangeKey="v1"/></t:Message>"#,
            "ErrorItemNotFound",
        ]) {
            assert!(message.contains(expected));
        }
        Ok(())
    }

    #[tokio::test]
    async fn get_item_one_snapshot_rejects_conflicting_repetitions() -> Result<(), BoxError> {
        let id = "<t:ItemId Id='a'/>";
        let keyed = "<t:ItemId Id='a' ChangeKey='v1'/>";
        let stale = MISSING.replace("ErrorItemNotFound", "ErrorInvalidChangeKey");
        for (first, second, messages) in [
            (id, id, format!("{FOUND}{}", FOUND.replace("v1", "v2"))),
            (id, id, format!("{MISSING}{FOUND}")),
            (keyed, keyed, format!("{stale}{MISSING}")),
            (keyed, id, format!("{stale}{FOUND}")),
            (id, keyed, format!("{FOUND}{stale}")),
        ] {
            let request = sample("GetItem").replace(id, &format!("{first}{second}"));
            let reply = dispatch_get_item_mode(request, true, |_| {
                response::plain_response(
                    get_item_reply(&messages),
                    StatusCode::OK,
                    "https",
                    REQUEST_ID,
                )
            })
            .await?;
            check(&reply, StatusCode::INTERNAL_SERVER_ERROR);
            let bytes = reply.into_body().collect().await?.to_bytes();
            let xml = std::str::from_utf8(&bytes)?;
            assert!(xml.contains("ErrorInternalServerError"));
            assert!(!xml.contains("NoError") && !xml.contains("ItemId"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn get_item_one_snapshot_rejects_bad_suffix_or_partial_receipts() -> Result<(), BoxError>
    {
        let request = sample("GetItem").replace(
            "</m:ItemIds>",
            "<t:ItemId Id='b' ChangeKey='v2'/></m:ItemIds>",
        );
        let second = FOUND.replace("Id='a'", "Id='b'").replace("v1", "v2");
        for messages in [
            FOUND.to_owned(),
            format!("{FOUND}{second}{MISSING}"),
            format!("{second}{FOUND}"),
            format!("{FOUND}{FOUND}"),
            format!("{FOUND}{second}").replace("v2", "v0"),
            format!("{FOUND}{second}").replace(" ChangeKey='v2'", ""),
            format!("{FOUND}{second}").replace("Id='b'", "Id='foreign'"),
            format!("{FOUND}{second}").replace("Id='b'", "Id='b' Other='x'"),
        ] {
            let reply = dispatch_get_item_mode(request.clone(), true, |body| {
                assert_eq!(body, request.as_bytes());
                response::plain_response(
                    get_item_reply(&messages),
                    StatusCode::OK,
                    "https",
                    REQUEST_ID,
                )
            })
            .await?;
            check(&reply, StatusCode::INTERNAL_SERVER_ERROR);
            let bytes = reply.into_body().collect().await?.to_bytes();
            let xml = std::str::from_utf8(&bytes)?;
            assert!(xml.contains("ErrorInternalServerError"));
            assert!(!xml.contains("NoError") && !xml.contains("ItemId"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn get_item_charges_late_errors_to_the_batch_budget() -> Result<(), BoxError> {
        let request = sample("GetItem").replace("</m:ItemIds>", "<t:ItemId Id='b'/></m:ItemIds>");
        let found = get_item_reply(FOUND);
        let mut busy = ews_soap::response_envelope(Operation::GetItem, "ErrorServerBusy", None)
            .map_err(|_| "invalid SOAP error fixture")?;
        busy.push_str(&" ".repeat(wire::MAX_BODY_BYTES - found.len() - busy.len()));
        for over in [false, true] {
            if over {
                busy.push(' ');
            }
            let first = Cell::new(true);
            let reply = dispatch_get_item(request.clone(), |_| {
                let (xml, status) = if first.replace(false) {
                    (found.clone(), StatusCode::OK)
                } else {
                    (busy.clone(), StatusCode::SERVICE_UNAVAILABLE)
                };
                response::plain_response(xml, status, "https", REQUEST_ID)
            })
            .await?;
            check(&reply, StatusCode::SERVICE_UNAVAILABLE);
            let bytes = reply.into_body().collect().await?.to_bytes();
            let xml = std::str::from_utf8(&bytes)?;
            if over {
                assert!(xml.contains("ErrorInternalServerError"));
                assert!(!xml.contains("ErrorServerBusy"));
            } else {
                assert_eq!(xml, busy);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn get_item_preserves_valid_http_errors_and_scrubs_auth_denials() -> Result<(), BoxError>
    {
        let request = sample("GetItem").replace("</m:ItemIds>", "<t:ItemId Id='b'/></m:ItemIds>");
        let busy =
            ews_soap::response_envelope(Operation::GetItem, "ErrorServerBusy", Some("Retry later"))
                .unwrap();
        for batch in [true, false] {
            for status in [
                StatusCode::SERVICE_UNAVAILABLE,
                StatusCode::UNAUTHORIZED,
                StatusCode::FORBIDDEN,
            ] {
                let calls = Cell::new(0);
                let reply = dispatch_get_item_mode(request.clone(), batch, |_| {
                    calls.set(calls.get() + 1);
                    if !batch && calls.get() == 1 {
                        return response::plain_response(
                            get_item_reply(FOUND),
                            StatusCode::OK,
                            "https",
                            REQUEST_ID,
                        );
                    }
                    let mut reply = response::plain_response(
                        if status == StatusCode::SERVICE_UNAVAILABLE {
                            busy.clone()
                        } else {
                            "private".into()
                        },
                        status,
                        "https",
                        REQUEST_ID,
                    );
                    reply
                        .headers_mut()
                        .insert("retry-after", HeaderValue::from_static("3"));
                    reply
                })
                .await?;
                assert_eq!(calls.get(), if batch { 1 } else { 2 });
                check(&reply, status);
                assert_eq!(
                    reply.headers().contains_key("retry-after"),
                    status == StatusCode::SERVICE_UNAVAILABLE
                );
                let bytes = reply.into_body().collect().await?.to_bytes();
                let xml = std::str::from_utf8(&bytes)?;
                match status {
                    StatusCode::SERVICE_UNAVAILABLE => assert_eq!(xml, busy),
                    StatusCode::UNAUTHORIZED => assert!(xml.is_empty()),
                    _ => {
                        assert!(xml.contains("<e:ResponseCode>ErrorAccessDenied</e:ResponseCode>"))
                    }
                }
                assert!(
                    !xml.contains("private") && !xml.contains("NoError") && !xml.contains("ItemId")
                );
            }
        }
        Ok(())
    }

    #[test]
    fn get_item_refuses_missing_ambiguous_and_mismatched_successes() {
        let requested = ItemId {
            id: "1".into(),
            change_key: Some("1-9".into()),
        };
        let xml = ews_soap::response_envelope(Operation::GetItem, "NoError", None).unwrap();
        let item = "<t:Item><t:ItemId Id='1' ChangeKey='1-9'/></t:Item>";
        for items in [
            String::new(),
            item.repeat(2),
            item.replace("Id='1'", "Id='2'"),
            item.replace("1-9", "1-8"),
            item.replace(" ChangeKey='1-9'", ""),
            item.replace("ChangeKey=", "Other='x' ChangeKey="),
            item.replace("<t:Item>", "<t:Item>unexpected"),
            item.replace("t:ItemId", "m:ItemId"),
        ] {
            let reply = xml.replace(
                "</m:GetItemResponseMessage>",
                &format!("<m:Items>{items}</m:Items></m:GetItemResponseMessage>"),
            );
            assert_eq!(
                get_item_results(reply.as_bytes(), std::slice::from_ref(&requested)),
                None
            );
        }
    }

    #[tokio::test]
    async fn get_item_never_publishes_a_partial_or_malformed_batch() -> Result<(), BoxError> {
        let id = "<t:ItemId Id='a'/>";
        let request = sample("GetItem").replace(id, &id.repeat(3));
        let missing =
            ews_soap::response_envelope(Operation::GetItem, "ErrorItemNotFound", None).unwrap();
        let no_item = ews_soap::response_envelope(Operation::GetItem, "NoError", None).unwrap();
        let mut too_large = missing.clone();
        too_large.push_str(&" ".repeat(wire::MAX_BODY_BYTES - too_large.len()));
        for unexpected in [
            no_item,
            missing.replace("ErrorItemNotFound", "ErrorInvalidChangeKey"),
            missing.replace(
                "ErrorItemNotFound",
                "ErrorAccessDenied</m:ResponseCode><m:ResponseCode>ErrorItemNotFound",
            ),
            missing.replace("ErrorItemNotFound", "NoError"),
            missing.replace("m:GetItemResponseMessage", "t:GetItemResponseMessage"),
            missing.replace("GetItemResponse", "FindItemResponse"),
            too_large,
        ] {
            let calls = Cell::new(0);
            let reply = dispatch_get_item(request.clone(), |_| {
                calls.set(calls.get() + 1);
                let xml = if calls.get() == 1 {
                    &missing
                } else {
                    &unexpected
                };
                response::plain_response(xml.clone(), StatusCode::OK, "https", REQUEST_ID)
            })
            .await?;
            check(&reply, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(calls.get(), 2);
            let bytes = reply.into_body().collect().await?.to_bytes();
            let xml = std::str::from_utf8(&bytes)?;
            assert!(xml.contains("ErrorInternalServerError"));
            assert!(!xml.contains("GetItemResponseMessage"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn get_item_bounds_the_entire_batch_before_any_lookup() -> Result<(), BoxError> {
        let id = "<t:ItemId Id='a'/>";
        let request = |count| sample("GetItem").replace(id, &id.repeat(count));
        let calls = Cell::new(0);
        let read = |_| {
            calls.set(calls.get() + 1);
            let xml =
                ews_soap::response_envelope(Operation::GetItem, "ErrorItemNotFound", None).unwrap();
            response::plain_response(xml, StatusCode::OK, "https", REQUEST_ID)
        };
        for invalid in [
            request(items::MAX_BATCH_ITEMS + 1),
            request(2).replace("IdOnly", "AllProperties"),
            request(2).replace("</m:ItemIds>", "<t:ItemId Id=''/></m:ItemIds>"),
            request(2).replace("</m:ItemIds>", &format!("<t:ItemId Id='{}'/></m:ItemIds>", "é".repeat(513))),
            request(2).replace("</m:ItemIds>", "<t:ItemId Id='b' ChangeKey='bad&#32;key'/></m:ItemIds>"),
            request(2).replace("</m:ItemShape>", "<t:AdditionalProperties><t:FieldURI FieldURI='item:Subject'/></t:AdditionalProperties></m:ItemShape>"),
            request(2).replace("</m:GetItem>", "<m:Other/></m:GetItem>"),
        ] {
            for batch in [false, true] {
                let reply = dispatch_get_item_mode(invalid.clone(), batch, read).await?;
                check(&reply, StatusCode::BAD_REQUEST);
                assert_eq!(calls.get(), 0);
            }
        }
        let reply = dispatch_get_item(request(items::MAX_BATCH_ITEMS), read).await?;
        check(&reply, StatusCode::OK);
        assert_eq!(calls.get(), items::MAX_BATCH_ITEMS);
        let bytes = reply.into_body().collect().await?.to_bytes();
        assert_eq!(
            std::str::from_utf8(&bytes)?
                .matches("ErrorItemNotFound")
                .count(),
            items::MAX_BATCH_ITEMS
        );
        calls.set(0);
        let mut exact = request(items::MAX_BATCH_ITEMS).replacen(
            "Id='a'",
            &format!("Id='{}'", "é".repeat(512)),
            1,
        );
        exact.push_str(&" ".repeat(wire::MAX_BODY_BYTES - exact.len()));
        let over = dispatch_get_item_mode(format!("{exact} "), true, read).await?;
        check(&over, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(calls.get(), 0);
        let reply = dispatch_get_item_mode(exact.clone(), true, |body| {
            calls.set(calls.get() + 1);
            assert_eq!(body, exact.as_bytes());
            response::plain_response(
                get_item_reply(&MISSING.repeat(items::MAX_BATCH_ITEMS)),
                StatusCode::OK,
                "https",
                REQUEST_ID,
            )
        })
        .await?;
        check(&reply, StatusCode::OK);
        assert_eq!(calls.get(), 1);
        let bytes = reply.into_body().collect().await?.to_bytes();
        assert_eq!(
            std::str::from_utf8(&bytes)?
                .matches("ErrorItemNotFound")
                .count(),
            items::MAX_BATCH_ITEMS
        );
        Ok(())
    }

    #[tokio::test]
    async fn get_item_stops_on_late_session_denial() -> Result<(), BoxError> {
        let id = "<t:ItemId Id='a'/>";
        let body = sample("GetItem").replace(id, &id.repeat(3));
        let calls = Cell::new(0);
        let read = |_: Vec<u8>| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                let xml =
                    ews_soap::response_envelope(Operation::GetItem, "NoError", None)
                        .unwrap()
                        .replace("</m:GetItemResponseMessage>",
                            "<m:Items><t:Item><t:ItemId Id='a'/></t:Item></m:Items></m:GetItemResponseMessage>");
                response::plain_response(xml, StatusCode::OK, "https", REQUEST_ID)
            } else {
                response::plain_response(
                    "private".to_owned(),
                    StatusCode::UNAUTHORIZED,
                    "https",
                    REQUEST_ID,
                )
            }
        };
        let reply = dispatch_get_item(body, read).await?;
        check(&reply, StatusCode::UNAUTHORIZED);
        assert!(reply.into_body().collect().await?.to_bytes().is_empty());
        assert_eq!(calls.get(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn routes_each_body_operation_and_replays_the_original_entity_once(
    ) -> Result<(), BoxError> {
        let (key, scope) = account()?;
        // Independent manifest: additions, omissions, aliases and wrong
        // adapter assignments must all be visible to this test.
        assert_eq!(Operation::ELEMENTS.len(), ROUTES.len());
        for &(name, operation) in Operation::ELEMENTS {
            assert_eq!(ROUTES.iter().filter(|(n, _)| *n == name).count(), 1);
            assert_eq!(
                ews_soap::classify_request(soap(name).as_bytes()),
                Ok(operation)
            );
        }
        for &(name, expected) in ROUTES {
            assert_eq!(
                Operation::ELEMENTS
                    .iter()
                    .filter(|(n, _)| *n == name)
                    .count(),
                1
            );
            let body = sample(name);
            let calls = Cell::new(0);
            let reply = SERVICE
                .dispatch(
                    post(body.clone()),
                    &context(),
                    REQUEST_ID,
                    Some(("verified", &MailboxAuthority::Owner, key)),
                    async |principal| {
                        assert_eq!(principal, "verified");
                        calls.set(calls.get() + 1);
                        Some((key, Some(scope)))
                    },
                    async |principal, binding, target, request| {
                        let op = match target {
                            Target::Adapter(op) => {
                                assert!(!matches!(
                                    op,
                                    Operation::CreateItem
                                        | Operation::SendItem
                                        | Operation::GetUserAvailability
                                ));
                                op
                            }
                            Target::Decoded(EwsRequest::CreateItem(item::Request::SendItem {
                                ..
                            })) => Operation::SendItem,
                            Target::Decoded(EwsRequest::CreateItem(
                                item::Request::CreateItem { .. },
                            )) => Operation::CreateItem,
                            Target::Decoded(EwsRequest::Availability(_)) => {
                                Operation::GetUserAvailability
                            }
                            Target::Decoded(_) => return Response::new(Body::default()),
                        };
                        assert_eq!(calls.get(), 2);
                        assert_eq!(principal, "verified");
                        assert_eq!(binding, scope);
                        assert_eq!(op.route(), expected, "{name}");
                        assert_eq!(op.name(), name.trim_end_matches("Request"));
                        assert_eq!(request.headers()["SOAPAction"], "DeleteItem");
                        assert_eq!(request.into_body(), body.as_bytes());
                        let mut reply = success(op);
                        reply
                            .headers_mut()
                            .insert(header::CACHE_CONTROL, HeaderValue::from_static("public"));
                        reply
                    },
                )
                .await;
            check(&reply, StatusCode::OK);
        }
        Ok(())
    }

    #[tokio::test]
    async fn create_and_send_validate_the_entire_batch_before_dispatch() -> Result<(), BoxError> {
        let create = sample("CreateItem");
        let send = sample("SendItem");
        let folder = "<m:SavedItemFolderId><t:FolderId Id='f'/></m:SavedItemFolderId>";
        let id = "<t:ItemId Id='draft'/>";
        for invalid in [
            create.replace(" MessageDisposition='SaveOnly'", ""),
            create
                .replace("SaveOnly", "SendOnly")
                .replace("<m:Items>", &format!("{folder}<m:Items>")),
            create
                .replace("SaveOnly", "SendAndSaveCopy")
                .replace("</m:Items>", "<t:Message/></m:Items>"),
            create.replace(
                "</m:Items>",
                &format!("{}</m:Items>", "<t:Message/>".repeat(16)),
            ),
            send.replace("<m:ItemIds>", &format!("{folder}<m:ItemIds>")),
            send.replace(id, &id.repeat(17)),
            send.replace(
                id,
                &format!("{id}<t:ItemId Id='b' ChangeKey='bad&#32;key'/>"),
            ),
        ] {
            refused(post(invalid), SCHEMA).await?;
        }
        Ok(())
    }

    #[test]
    fn item_write_receipts_match_count_and_disposition() {
        let create = |messages: &str| get_item_reply(messages).replace("GetItem", "CreateItem");
        let save = ItemWrite::Create(item::MessageDisposition::SaveOnly, 2);
        let other = FOUND.replace("Id='a'", "Id='b'");
        let failure = MISSING.replace(
            "</m:GetItemResponseMessage>",
            "<m:Items/></m:GetItemResponseMessage>",
        );
        assert!(save.validate(&create(&format!("{FOUND}{other}"))).is_some());
        assert!(save
            .validate(&create(&format!("{FOUND}{failure}")))
            .is_some());
        for invalid in [
            FOUND.to_owned(),
            format!("{FOUND}{other}{failure}"),
            format!("{FOUND}{FOUND}"),
            format!("{FOUND}{other}").replace("Id='b'", "Id='b' Other='x'"),
            format!("{FOUND}{other}").replace("v1", "bad&#32;key"),
        ] {
            assert!(save.validate(&create(&invalid)).is_none());
        }
        let sent = get_item_reply(MISSING)
            .replace("GetItem", "SendItem")
            .replace("ErrorItemNotFound", "NoError")
            .replace("'Error'", "'Success'");
        assert!(ItemWrite::Send(1).validate(&sent).is_some());
        assert!(ItemWrite::Send(2).validate(&sent).is_none());
        let leaked = get_item_reply(FOUND).replace("GetItem", "SendItem");
        assert!(ItemWrite::Send(1).validate(&leaked).is_none());
    }

    #[tokio::test]
    async fn submission_requires_send_as_even_after_both_live_checks() -> Result<(), BoxError> {
        use DelegatePermission::{FullAccess, Read, SendAs, SendOnBehalf};
        let (key, scope) = account()?;
        for grants in [vec![FullAccess], vec![Read], vec![FullAccess, SendOnBehalf]] {
            let authority = MailboxAuthority::Delegated(grants.into_iter().collect());
            for body in [
                sample("SendItem"),
                sample("CreateItem").replace("SaveOnly", "SendOnly"),
                sample("CreateItem").replace("SaveOnly", "SendAndSaveCopy"),
            ] {
                let checks = Cell::new(0);
                let called = Cell::new(false);
                let reply = SERVICE
                    .dispatch(
                        post(body),
                        &context(),
                        REQUEST_ID,
                        Some(((), &authority, key)),
                        async |_| {
                            checks.set(checks.get() + 1);
                            Some((key, Some(scope)))
                        },
                        async |_, _, _, _| {
                            called.set(true);
                            Response::new(Body::default())
                        },
                    )
                    .await;
                check(&reply, StatusCode::FORBIDDEN);
                assert_eq!(checks.get(), 2);
                assert!(!called.get());
                let bytes = reply.into_body().collect().await?.to_bytes();
                assert!(std::str::from_utf8(&bytes)?
                    .contains("<e:ResponseCode>ErrorAccessDenied</e:ResponseCode>"));
            }
        }
        let sender = MailboxAuthority::Delegated([SendAs].into());
        let reply = SERVICE
            .dispatch(
                post(sample("SendItem")),
                &context(),
                REQUEST_ID,
                Some(((), &sender, key)),
                async |_| Some((key, Some(scope))),
                async |_, bound, target, _| {
                    assert_eq!(bound, scope);
                    assert!(matches!(
                        target,
                        Target::Decoded(EwsRequest::CreateItem(item::Request::SendItem { .. }))
                    ));
                    success(Operation::SendItem)
                },
            )
            .await;
        check(&reply, StatusCode::OK);
        Ok(())
    }

    #[tokio::test]
    async fn disabled_wrong_path_and_missing_principal_do_not_read_or_resolve() {
        for (service, path, status) in [
            (
                EwsDispatchService::default(),
                "/EWS/Exchange.asmx",
                StatusCode::NOT_FOUND,
            ),
            (SERVICE, "/EWS/other", StatusCode::NOT_FOUND),
            (SERVICE, "/ews/exchange.asmx", StatusCode::UNAUTHORIZED),
        ] {
            let mut request = unreadable();
            *request.uri_mut() = hyper::Uri::from_static(path);
            *request.method_mut() = Method::GET;
            request.headers_mut().clear();
            let lookup = Cell::new(false);
            let reply = service
                .dispatch(
                    request,
                    &context(),
                    REQUEST_ID,
                    None,
                    async |_| {
                        lookup.set(true);
                        None
                    },
                    never,
                )
                .await;
            assert!(!lookup.get());
            check(&reply, status);
        }
    }

    #[tokio::test]
    async fn missing_stale_and_mismatched_authority_fail_before_polling() -> Result<(), BoxError> {
        let (key, scope) = account()?;
        for current in [
            None,
            Some(AuthorityKey {
                actor: ActorId::new(8).map_err(|_| "invalid actor fixture")?,
                ..key
            }),
            Some(AuthorityKey {
                scope: ResourceScope::Mailbox(
                    MailboxId::new(12).map_err(|_| "invalid mailbox fixture")?,
                ),
                ..key
            }),
            Some(AuthorityKey {
                scope: ResourceScope::User(key.actor),
                ..key
            }),
            Some(AuthorityKey {
                generation: Generation(4),
                ..key
            }),
            Some(AuthorityKey {
                generation: Generation(6),
                ..key
            }),
        ] {
            let reply = SERVICE
                .dispatch(
                    unreadable(),
                    &context(),
                    REQUEST_ID,
                    Some(((), &MailboxAuthority::Owner, key)),
                    async |_| current.map(|key| (key, Some(scope))),
                    never,
                )
                .await;
            check(&reply, StatusCode::UNAUTHORIZED);
        }
        let zero = AuthorityKey {
            generation: Generation(0),
            ..key
        };
        let reply = SERVICE
            .dispatch(
                unreadable(),
                &context(),
                REQUEST_ID,
                Some(((), &MailboxAuthority::Owner, zero)),
                async |_| Some((zero, Some(scope))),
                never,
            )
            .await;
        check(&reply, StatusCode::UNAUTHORIZED);
        Ok(())
    }

    #[tokio::test]
    async fn tenant_and_account_must_match_before_and_after_upload() -> Result<(), BoxError> {
        let (key, scope) = account()?;
        for bad in [
            None,
            Some(MailboxScope {
                tenant_id: 0,
                ..scope
            }),
            Some(MailboxScope {
                mailbox: MailboxId::new(12).map_err(|_| "invalid mailbox fixture")?,
                ..scope
            }),
        ] {
            let reply = SERVICE
                .dispatch(
                    unreadable(),
                    &context(),
                    REQUEST_ID,
                    Some(((), &MailboxAuthority::Owner, key)),
                    async |_| Some((key, bad)),
                    never,
                )
                .await;
            check(&reply, StatusCode::FORBIDDEN);
        }
        let current = Cell::new(scope);
        let other = MailboxScope {
            tenant_id: 4,
            ..scope
        };
        let reply = SERVICE
            .dispatch(
                post(soap("SendItem")),
                &context(),
                REQUEST_ID,
                Some(((), &MailboxAuthority::Owner, key)),
                async |_| Some((key, Some(current.replace(other)))),
                never,
            )
            .await;
        check(&reply, StatusCode::FORBIDDEN);
        let bytes = reply.into_body().collect().await?.to_bytes();
        assert!(std::str::from_utf8(&bytes)?.contains("ErrorAccessDenied"));
        Ok(())
    }

    #[tokio::test]
    async fn revocation_during_upload_blocks_every_route() -> Result<(), BoxError> {
        let (key, scope) = account()?;
        for &(name, _) in ROUTES {
            let live = Cell::new(Some((key, Some(scope))));
            let reply = SERVICE
                .dispatch(
                    post(sample(name)),
                    &context(),
                    REQUEST_ID,
                    Some(((), &MailboxAuthority::Owner, key)),
                    async |_| live.take(),
                    never,
                )
                .await;
            check(&reply, StatusCode::UNAUTHORIZED);
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejects_unknown_wrong_namespace_ambiguous_and_impersonated_operations(
    ) -> Result<(), BoxError> {
        refused(
            post(soap("Unknown")),
            (StatusCode::NOT_IMPLEMENTED, Some("ErrorUnsupported")),
        )
        .await?;
        for attr in ["mailbox_id", "m:AccountId", "TenantId"] {
            let xml = soap("GetItem").replace("<m:GetItem/>", &format!("<m:GetItem {attr}='12'/>"));
            refused(post(xml), DENIED).await?;
        }
        refused(
            post(soap("GetItem").replace("m:GetItem", "s:GetItem")),
            SCHEMA,
        )
        .await?;
        refused(
            post(soap("GetItem").replace("</s:Body>", "<m:MoveItem/></s:Body>")),
            SCHEMA,
        )
        .await?;
        for &(name, _) in ROUTES {
            let xml = soap(name);
            for (bad, expected) in [
                (xml.replace("</s:Body>", "<m:DeleteItem/></s:Body>"), SCHEMA),
                (xml.replace("</s:Body>", "</s:Body><s:Body/>"), SCHEMA),
                (
                    xml.replace("/></s:Body>", " xmlns:m='urn:spoof'/></s:Body>"),
                    SCHEMA,
                ),
                (xml.replace("/></s:Body>", "></m:Other></s:Body>"), INVALID),
                (format!("{xml}trailing"), INVALID),
            ] {
                refused(post(bad), expected).await?;
            }
        }
        for name in [
            "ExchangeImpersonation",
            "SerializedSecurityContext",
            "TenantId",
            "AccountId",
            "MailboxId",
        ] {
            let xml = soap("FindItem")
                .replace("<s:Header/>", &format!("<s:Header><m:{name}/></s:Header>"));
            refused(post(xml), DENIED).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejects_oversized_declared_and_streamed_bodies_and_transport_errors(
    ) -> Result<(), BoxError> {
        let mut request = unreadable();
        request.headers_mut().insert(
            header::CONTENT_LENGTH,
            (ews_soap::MAX_BODY_BYTES + 1).into(),
        );
        refused(request, (StatusCode::PAYLOAD_TOO_LARGE, None)).await?;

        let mut exact = soap("FindItem").into_bytes();
        exact.resize(ews_soap::MAX_BODY_BYTES, b' ');
        assert_eq!(
            read_operation(&mut post(exact.clone()))
                .await
                .map(|(op, _)| op),
            Ok(Operation::FindItem)
        );
        let mut request = post("");
        let frames = [
            Ok(Frame::data(Bytes::from(exact))),
            Ok(Frame::data(Bytes::from_static(b" "))),
        ];
        *request.body_mut() = StreamBody::new(stream::iter(frames)).boxed();
        refused(request, (StatusCode::PAYLOAD_TOO_LARGE, None)).await?;

        let mut request = post("");
        let frames = [
            Ok(Frame::data(Bytes::from(soap("FindItem")))),
            Err("stream failure".into()),
        ];
        *request.body_mut() = StreamBody::new(stream::iter(frames)).boxed();
        refused(request, INVALID).await?;
        Ok(())
    }

    #[tokio::test]
    async fn refuses_bad_method_media_and_framing_before_polling() -> Result<(), BoxError> {
        let (key, scope) = account()?;
        let mut get = unreadable();
        *get.method_mut() = Method::GET;
        let reply = SERVICE
            .dispatch(
                get,
                &context(),
                REQUEST_ID,
                Some(((), &MailboxAuthority::Owner, key)),
                async |_| Some((key, Some(scope))),
                never,
            )
            .await;
        check(&reply, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(reply.headers()[header::ALLOW], "POST");

        let mut missing = unreadable();
        missing.headers_mut().remove(header::CONTENT_TYPE);
        refused(missing, (StatusCode::UNSUPPORTED_MEDIA_TYPE, None)).await?;
        for (header, value) in [
            (header::CONTENT_TYPE, "text/xml"),
            (header::CONTENT_ENCODING, "gzip"),
        ] {
            let mut request = unreadable();
            request
                .headers_mut()
                .append(header, HeaderValue::from_static(value));
            refused(request, (StatusCode::UNSUPPORTED_MEDIA_TYPE, None)).await?;
        }
        for (header, value) in [
            (header::CONTENT_LENGTH, "1"),
            (header::TRANSFER_ENCODING, "chunked"),
        ] {
            let mut request = unreadable();
            request
                .headers_mut()
                .insert(header::CONTENT_LENGTH, 1.into());
            request
                .headers_mut()
                .append(header, HeaderValue::from_static(value));
            refused(request, INVALID).await?;
        }
        let mut request = post(soap("FindItem"));
        request
            .headers_mut()
            .insert(header::CONTENT_LENGTH, 1.into());
        refused(request, INVALID).await?;
        Ok(())
    }

    #[test]
    fn only_the_direct_messages_child_can_select_an_adapter() {
        let body = soap("UpdateFolder")
            .replace("<s:Header/>", "<s:Header><m:DeleteItem/></s:Header>")
            .replace(
                "<m:UpdateFolder/>",
                "<m:UpdateFolder><m:GetDelegate/></m:UpdateFolder>",
            );
        assert_eq!(
            ews_dispatch::classify(body.as_bytes()),
            Ok(Operation::UpdateFolder)
        );
        let foreign = soap("UpdateFolder").replace("xmlns:m='http:", "xmlns:m='urn:");
        assert!(ews_dispatch::classify(foreign.as_bytes()).is_err());
    }

    #[tokio::test]
    async fn notification_stream_is_never_polled_by_either_gateway() {
        let mut reply = Response::new(unreadable().into_body());
        reply.extensions_mut().insert(NotificationStream(()));
        for _ in 0..2 {
            reply = finish(Operation::GetStreamingEvents, reply, &context(), REQUEST_ID).await;
            check(&reply, StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn normalizes_a_late_authentication_refusal() -> Result<(), BoxError> {
        let (key, scope) = account()?;
        let reply = SERVICE
            .dispatch(
                post(sample("GetItem")),
                &context(),
                REQUEST_ID,
                Some(((), &MailboxAuthority::Owner, key)),
                async |_| Some((key, Some(scope))),
                async |_, _, _, _| {
                    let mut reply = Response::new(Body::default());
                    *reply.status_mut() = StatusCode::UNAUTHORIZED;
                    reply
                        .headers_mut()
                        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic"));
                    reply
                        .headers_mut()
                        .insert(header::CACHE_CONTROL, HeaderValue::from_static("public"));
                    reply
                },
            )
            .await;
        check(&reply, StatusCode::UNAUTHORIZED);
        Ok(())
    }
}
