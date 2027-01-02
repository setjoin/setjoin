//! Unmounted SOAP 1.1 adapter for mailbox-scoped EWS item batches.
#![forbid(unsafe_code)]

use crate::{Body, RequestContext};
use hyper::header::{self, HeaderValue};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::principals::{MailboxPrincipal, MutateCapability, PrincipalError};
use setjoin_http_wire::{ews_batch_item_ops as batch, input, response, xml_escape};

pub use crate::ews_oof_adapter::DispatchError;

#[derive(Default)]
pub struct EwsBatchItemOpsAdapter {
    pub enabled: bool,
}

/// Owned lookup results can cross the host's async database boundary. Keep
/// the actual mailbox of each row so the planner can discard foreign data.
pub struct Snapshot {
    pub mailbox_id: i64,
    pub legal_hold: bool,
    pub items: Vec<Item>,
    pub destination: Option<Destination>,
}

pub struct Item {
    pub mailbox_id: i64,
    pub id: String,
    pub change_key: String,
    pub legal_hold: bool,
}

pub struct Destination {
    pub mailbox_id: i64,
    pub folder: batch::FolderId,
}

pub type Outcomes<T = ()> = Vec<Result<T, batch::ItemError>>;

/// Return the identity and key from the write transaction, including for a
/// no-op. A later lookup could supply a different writer's ChangeKey.
pub struct UpdatedItem {
    pub mailbox_id: i64,
    pub id: String,
    pub change_key: String,
}

impl UpdatedItem {
    fn matches(&self, action: &batch::Mutation<'_>) -> bool {
        // The planner already validated the ID. Apply the batch decoder's
        // identifier bounds to the new key before escaping it as an attribute.
        self.mailbox_id == action.mailbox_id
            && self.id == action.id
            && (1..=1024).contains(&self.change_key.len())
            && !self.change_key.chars().any(|c| {
                c.is_control() || c.is_whitespace() || matches!(c, '\u{fffe}' | '\u{ffff}')
            })
    }
}

pub enum BatchResults {
    Status(Outcomes),
    Updated(Outcomes<UpdatedItem>),
}

// Status-only callbacks remain valid for operations without a replacement key.
impl From<Outcomes> for BatchResults {
    fn from(outcomes: Outcomes) -> Self {
        Self::Status(outcomes)
    }
}

impl EwsBatchItemOpsAdapter {
    /// Look up only authorized requested items and the requested destination.
    /// Execute receives only eligible mutations. Recheck scope, holds and
    /// ChangeKeys atomically and return one outcome per mutation in order.
    /// Only a confirmed commit may report success. Use BatchResults::Updated
    /// for UpdateItem to return the committed versions in mutation order.
    pub async fn handle<R: Into<BatchResults>>(
        &self,
        request: Request<Body>,
        principal: Option<&MailboxPrincipal>,
        ctx: &RequestContext,
        request_id: &str,
        lookup: impl AsyncFnOnce(&MutateCapability, &batch::Request) -> Result<Snapshot, DispatchError>,
        execute: impl AsyncFnOnce(&MutateCapability, &[batch::Mutation<'_>]) -> Result<R, DispatchError>,
    ) -> Response<Body> {
        let result = async {
            if !self.enabled {
                return Err(StatusCode::NOT_FOUND);
            }
            let principal = principal.ok_or(StatusCode::UNAUTHORIZED)?;
            let (cap, body) = read_authorized(request, principal.require_mutate()).await?;
            process(
                &body,
                cap.mailbox().get(),
                async |request| lookup(&cap, request).await,
                async |actions| execute(&cap, actions).await.map(Into::into),
            )
            .await
        }
        .await;
        reply(result, ctx, request_id)
    }
}

fn reply(
    result: Result<String, StatusCode>,
    ctx: &RequestContext,
    request_id: &str,
) -> Response<Body> {
    let scheme = ctx.identity.proto;
    match result {
        Ok(xml) => {
            let mut reply = response::plain_response(xml, StatusCode::OK, scheme, request_id);
            reply.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/xml; charset=utf-8"),
            );
            reply
        }
        Err(status) => {
            let mut reply = response::empty_response(status, scheme, request_id);
            if status == StatusCode::UNAUTHORIZED {
                reply.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
                );
            } else if status == StatusCode::METHOD_NOT_ALLOWED {
                reply
                    .headers_mut()
                    .insert(header::ALLOW, HeaderValue::from_static("POST"));
            }
            reply
        }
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

async fn read_authorized(
    request: Request<Body>,
    capability: Result<MutateCapability, PrincipalError>,
) -> Result<(MutateCapability, Vec<u8>), StatusCode> {
    let cap = capability.map_err(|_| StatusCode::FORBIDDEN)?;
    let body = read(request).await?;
    Ok((cap, body))
}

async fn read(mut request: Request<Body>) -> Result<Vec<u8>, StatusCode> {
    if request.headers().contains_key(header::CONTENT_ENCODING) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if !soap_content_type(request.headers()) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    input::read_body(&mut request, batch::MAX_BODY_BYTES)
        .await
        .map_err(|code| match code {
            413 => StatusCode::PAYLOAD_TOO_LARGE,
            _ => StatusCode::BAD_REQUEST,
        })
}

fn dispatch_status(error: DispatchError) -> StatusCode {
    match error {
        DispatchError::Forbidden => StatusCode::FORBIDDEN,
        DispatchError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        DispatchError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn decode_status(error: batch::Error) -> StatusCode {
    match error {
        batch::Error::MailboxScope => StatusCode::FORBIDDEN,
        batch::Error::TooLarge | batch::Error::TooManyItems => StatusCode::PAYLOAD_TOO_LARGE,
        // Match ews_handler's SCHEMA marker. finish turns it into an HTTP 400
        // SOAP fault without conflating field validation with transport errors.
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

async fn process(
    body: &[u8],
    mailbox_id: i64,
    lookup: impl AsyncFnOnce(&batch::Request) -> Result<Snapshot, DispatchError>,
    execute: impl AsyncFnOnce(&[batch::Mutation<'_>]) -> Result<BatchResults, DispatchError>,
) -> Result<String, StatusCode> {
    let request = batch::decode_request(body, mailbox_id).map_err(decode_status)?;
    let snapshot = lookup(&request).await.map_err(dispatch_status)?;
    let plan = snapshot.plan(&request)?;
    let actions: Vec<_> = plan.mutations().collect();
    let results = if actions.is_empty() {
        BatchResults::Status(Vec::new())
    } else {
        execute(&actions).await.map_err(dispatch_status)?
    };
    match results {
        BatchResults::Status(outcomes)
            if request.operation() == &batch::Operation::UpdateItem
                && outcomes.iter().any(Result::is_ok) =>
        {
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
        BatchResults::Status(outcomes) => plan
            .encode_response(&outcomes)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR),
        BatchResults::Updated(outcomes) if request.operation() == &batch::Operation::UpdateItem => {
            encode_updates(&plan, &outcomes)
        }
        BatchResults::Updated(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

fn encode_updates(
    plan: &batch::BatchPlan<'_>,
    outcomes: &[Result<UpdatedItem, batch::ItemError>],
) -> Result<String, StatusCode> {
    let invalid = StatusCode::INTERNAL_SERVER_ERROR;
    if outcomes.len() != plan.mutations().count() {
        return Err(invalid);
    }
    let mut outcomes = outcomes.iter();
    let mut xml = String::from(
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         xmlns:m=\"http://schemas.microsoft.com/exchange/services/2006/messages\" \
         xmlns:t=\"http://schemas.microsoft.com/exchange/services/2006/types\">\
         <s:Body><m:UpdateItemResponse><m:ResponseMessages>",
    );
    for receipt in plan.receipts() {
        // Planner refusals occupy a response position but consume no outcome.
        let error = match receipt {
            batch::Receipt::Error(error) => error,
            batch::Receipt::Success(action) => match outcomes.next().ok_or(invalid)? {
                Err(error) => error,
                Ok(item) if item.matches(action) => {
                    xml.push_str(&format!(
                        "<m:UpdateItemResponseMessage ResponseClass=\"Success\">\
                         <m:ResponseCode>NoError</m:ResponseCode><m:Items><t:Message>\
                         <t:ItemId Id=\"{}\" ChangeKey=\"{}\"/></t:Message></m:Items>\
                         </m:UpdateItemResponseMessage>",
                        xml_escape(&item.id),
                        xml_escape(&item.change_key),
                    ));
                    continue;
                }
                Ok(_) => return Err(invalid),
            },
        };
        xml.push_str(&format!(
            "<m:UpdateItemResponseMessage ResponseClass=\"Error\">\
             <m:ResponseCode>{}</m:ResponseCode><m:Items/></m:UpdateItemResponseMessage>",
            error.response_code(),
        ));
    }
    xml.push_str("</m:ResponseMessages></m:UpdateItemResponse></s:Body></s:Envelope>");
    if xml.len() > batch::MAX_BODY_BYTES {
        return Err(invalid);
    }
    Ok(xml)
}

impl Snapshot {
    fn plan<'a>(&self, request: &'a batch::Request) -> Result<batch::BatchPlan<'a>, StatusCode> {
        if self.mailbox_id != request.mailbox_id() {
            return Err(StatusCode::FORBIDDEN);
        }
        if self.items.len() > batch::MAX_BATCH_ITEMS {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        let items: Vec<_> = self
            .items
            .iter()
            .map(|item| batch::ItemState {
                mailbox_id: item.mailbox_id,
                id: &item.id,
                change_key: &item.change_key,
                legal_hold: item.legal_hold,
            })
            .collect();
        let state = batch::MailboxState {
            mailbox_id: self.mailbox_id,
            legal_hold: self.legal_hold,
            items: &items,
            destination: self.destination.as_ref().map(|dest| batch::FolderState {
                mailbox_id: dest.mailbox_id,
                folder: &dest.folder,
            }),
        };
        request
            .plan(&state)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_projection::{context, REQUEST_ID};
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full, StreamBody};
    use hyper::body::Frame;
    use setjoin_http_wire::ews_soap::{validate_response, Operation};

    const ONE: &str = "<t:ItemId Id='one' ChangeKey='v1'/>";

    fn envelope(operation: &str) -> String {
        format!(
            "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
             xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
             xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
             <s:Body>{operation}</s:Body></s:Envelope>"
        )
    }

    fn delete(ids: &str) -> String {
        envelope(&format!(
            "<m:DeleteItem DeleteType='HardDelete'><m:ItemIds>{ids}</m:ItemIds></m:DeleteItem>"
        ))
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

    fn unpollable() -> Request<Body> {
        let mut request = post("");
        *request.body_mut() = StreamBody::new(futures_util::stream::poll_fn(|_| {
            panic!("request body polled before admission")
        }))
        .boxed();
        request
    }

    fn item(id: &str) -> Item {
        Item {
            mailbox_id: 42,
            id: id.into(),
            change_key: "v1".into(),
            legal_hold: false,
        }
    }

    fn snapshot() -> Snapshot {
        Snapshot {
            mailbox_id: 42,
            legal_hold: false,
            items: vec![item("one")],
            destination: None,
        }
    }

    async fn never_execute(_: &[batch::Mutation<'_>]) -> Result<BatchResults, DispatchError> {
        panic!("refused request reached execution")
    }

    #[tokio::test]
    async fn disabled_and_unauthenticated_precede_all_request_checks() {
        for (adapter, expected) in [
            (EwsBatchItemOpsAdapter::default(), StatusCode::NOT_FOUND),
            (
                EwsBatchItemOpsAdapter { enabled: true },
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let mut request = unpollable();
            *request.method_mut() = Method::GET;
            request
                .headers_mut()
                .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            let response = adapter
                .handle::<Outcomes>(
                    request,
                    None,
                    &context(),
                    REQUEST_ID,
                    async |_, _| panic!("unexpected lookup"),
                    async |_, _| panic!("unexpected execution"),
                )
                .await;
            assert_eq!(response.status(), expected);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(
                response.headers().contains_key(header::WWW_AUTHENTICATE),
                expected == StatusCode::UNAUTHORIZED
            );
            assert!(response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty());
        }
    }

    #[tokio::test]
    async fn denied_mutation_never_polls_the_soap_body() {
        let denied = Err(PrincipalError::Forbidden("read-only mailbox"));
        assert!(matches!(
            read_authorized(unpollable(), denied).await,
            Err(StatusCode::FORBIDDEN)
        ));
    }

    #[tokio::test]
    async fn requires_unencoded_soap_11_post_before_reading() {
        for value in ["", "identity", "gzip"] {
            let mut request = unpollable();
            request
                .headers_mut()
                .insert(header::CONTENT_ENCODING, HeaderValue::from_static(value));
            assert_eq!(read(request).await, Err(StatusCode::UNSUPPORTED_MEDIA_TYPE));
        }
        let mut get = unpollable();
        *get.method_mut() = Method::GET;
        let status = read(get).await.unwrap_err();
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            reply(Err(status), &context(), REQUEST_ID).headers()[header::ALLOW],
            "POST"
        );

        for values in [
            vec![],
            vec!["application/soap+xml"],
            vec!["text/xml; charset=utf-16"],
            vec!["text/xml", "text/xml"],
        ] {
            let mut request = unpollable();
            request.headers_mut().clear();
            for value in values {
                request
                    .headers_mut()
                    .append(header::CONTENT_TYPE, HeaderValue::from_static(value));
            }
            assert_eq!(read(request).await, Err(StatusCode::UNSUPPORTED_MEDIA_TYPE));
        }
    }

    #[tokio::test]
    async fn reads_through_the_last_frame_and_enforces_the_byte_limit() {
        let mut bytes = delete(ONE).into_bytes();
        bytes.resize(batch::MAX_BODY_BYTES, b' ');
        assert_eq!(
            read(post(bytes.clone())).await.unwrap().len(),
            batch::MAX_BODY_BYTES
        );
        let mut request = post("");
        let frames = [
            Ok(Frame::data(Bytes::from(bytes))),
            Ok(Frame::data(Bytes::from_static(b" "))),
        ];
        *request.body_mut() = StreamBody::new(futures_util::stream::iter(frames)).boxed();
        assert_eq!(read(request).await, Err(StatusCode::PAYLOAD_TOO_LARGE));

        let mut request = post("");
        let frames = [
            Ok(Frame::data(Bytes::from(delete(ONE)))),
            Err("broken stream".into()),
        ];
        *request.body_mut() = StreamBody::new(futures_util::stream::iter(frames)).boxed();
        assert_eq!(read(request).await, Err(StatusCode::BAD_REQUEST));
    }

    #[tokio::test]
    async fn invalid_envelopes_and_excess_items_never_reach_lookup() {
        let xml = delete(ONE);
        let schema = StatusCode::UNPROCESSABLE_ENTITY;
        for (body, status) in [
            (format!("{xml}trailing"), schema),
            (
                xml.replace(
                    "<s:Body>",
                    "<s:Header><t:ExchangeImpersonation/></s:Header><s:Body>",
                ),
                schema,
            ),
            (
                xml.replace("DeleteType=", "MailboxId='7' DeleteType="),
                schema,
            ),
            (
                delete(&ONE.repeat(batch::MAX_BATCH_ITEMS + 1)),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
        ] {
            let result = process(
                body.as_bytes(),
                42,
                async |_| panic!("unexpected lookup"),
                never_execute,
            )
            .await;
            assert_eq!(result, Err(status));
        }
    }

    #[tokio::test]
    async fn invalid_batch_fields_reach_the_gateway_as_schema_faults() {
        let body = delete(ONE).replace("HardDelete", "Invalid");
        let result = process(
            body.as_bytes(),
            42,
            async |_| panic!("unexpected lookup"),
            never_execute,
        )
        .await;
        let ctx = context();
        let response = crate::ews_handler::finish(
            Operation::DeleteItem,
            reply(result, &ctx, REQUEST_ID),
            &ctx,
            REQUEST_ID,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let xml = std::str::from_utf8(&bytes).unwrap();
        assert!(xml.contains("<e:ResponseCode>ErrorSchemaValidation</e:ResponseCode>"));
        assert!(!xml.contains("ErrorInvalidRequest"));
    }

    #[tokio::test]
    async fn rejects_wrong_mailbox_and_overlong_snapshots() {
        let mut foreign = snapshot();
        foreign.mailbox_id = 7;
        let mut excess = snapshot();
        excess
            .items
            .extend((0..batch::MAX_BATCH_ITEMS).map(|_| item("extra")));
        for (state, status) in [
            (foreign, StatusCode::FORBIDDEN),
            (excess, StatusCode::INTERNAL_SERVER_ERROR),
        ] {
            assert_eq!(
                process(
                    delete(ONE).as_bytes(),
                    42,
                    async move |_| Ok(state),
                    never_execute
                )
                .await,
                Err(status)
            );
        }
    }

    #[tokio::test]
    async fn foreign_destination_and_mailbox_hold_never_execute() {
        for name in ["MoveItem", "CopyItem"] {
            let xml = envelope(&format!(
                "<m:{name}><m:ToFolderId><t:DistinguishedFolderId Id='inbox'/></m:ToFolderId>\
                 <m:ItemIds>{ONE}</m:ItemIds></m:{name}>"
            ));
            let result = process(
                xml.as_bytes(),
                42,
                async |_| {
                    Ok(Snapshot {
                        destination: Some(Destination {
                            mailbox_id: 7,
                            folder: batch::FolderId::Distinguished("inbox".into()),
                        }),
                        ..snapshot()
                    })
                },
                never_execute,
            )
            .await
            .unwrap();
            assert!(result.contains("ErrorFolderNotFound"));
        }
        let held = process(
            delete(ONE).as_bytes(),
            42,
            async |_| {
                Ok(Snapshot {
                    legal_hold: true,
                    ..snapshot()
                })
            },
            never_execute,
        )
        .await
        .unwrap();
        assert!(held.contains("ErrorAccessDenied"));
    }

    #[tokio::test]
    async fn only_eligible_mutations_execute_and_results_keep_request_order() {
        let ids = format!(
            "{ONE}<t:ItemId Id='foreign' ChangeKey='v1'/><t:ItemId Id='held' ChangeKey='v1'/>\
            <t:ItemId Id='stale' ChangeKey='old'/>{ONE}<t:ItemId Id='two' ChangeKey='v1'/>"
        );
        let body = read(post(delete(&ids))).await.unwrap();
        let result = process(
            &body,
            42,
            async |request| {
                assert_eq!(request.mailbox_id(), 42);
                assert_eq!(
                    request.item_ids().collect::<Vec<_>>(),
                    ["one", "foreign", "held", "stale", "one", "two"]
                );
                let mut state = snapshot();
                state.items.extend([
                    Item {
                        mailbox_id: 7,
                        ..item("foreign")
                    },
                    Item {
                        legal_hold: true,
                        ..item("held")
                    },
                    item("stale"),
                    item("two"),
                ]);
                Ok(state)
            },
            async |actions| {
                assert_eq!(
                    actions.iter().map(|m| m.id).collect::<Vec<_>>(),
                    ["one", "two"]
                );
                assert!(actions
                    .iter()
                    .all(|m| m.mailbox_id == 42 && m.expected_change_key == "v1"));
                Ok(BatchResults::Status(vec![
                    Err(batch::ItemError::Internal),
                    Ok(()),
                ]))
            },
        )
        .await;
        let response = reply(result, &context(), REQUEST_ID);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/xml; charset=utf-8"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()["x-request-id"], REQUEST_ID);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let xml = std::str::from_utf8(&bytes).unwrap();
        assert!(!xml.contains("foreign"));
        assert_eq!(
            xml.split("<m:ResponseCode>")
                .skip(1)
                .map(|s| s.split_once('<').unwrap().0)
                .collect::<Vec<_>>(),
            [
                "ErrorInternalServerError",
                "ErrorItemNotFound",
                "ErrorAccessDenied",
                "ErrorInvalidChangeKey",
                "ErrorInvalidRequest",
                "NoError"
            ]
        );
    }

    fn update(ids: &[&str]) -> String {
        let mut changes = String::new();
        for id in ids {
            changes.push_str(&format!(
                "<t:ItemChange><t:ItemId Id='{id}' ChangeKey='v1'/><t:Updates><t:SetItemField>\
                 <t:FieldURI FieldURI='message:IsRead'/><t:Message><t:IsRead>false</t:IsRead></t:Message>\
                 </t:SetItemField></t:Updates></t:ItemChange>"
            ));
        }
        envelope(&format!(
            "<m:UpdateItem ConflictResolution='NeverOverwrite'><m:ItemChanges>\
             {changes}</m:ItemChanges></m:UpdateItem>"
        ))
    }

    fn updated(id: &str, key: &str) -> UpdatedItem {
        UpdatedItem {
            mailbox_id: 42,
            id: id.into(),
            change_key: key.into(),
        }
    }

    #[tokio::test]
    async fn update_passes_the_versioned_patch_to_execution() {
        let xml = update(&["one"]);
        let result = process(
            xml.as_bytes(),
            42,
            async |_| Ok(snapshot()),
            async |actions| {
                assert!(matches!(
                    actions,
                    [batch::Mutation {
                        mailbox_id: 42,
                        operation: batch::Operation::UpdateItem,
                        id: "one",
                        expected_change_key: "v1",
                        updates: Some(batch::Updates {
                            is_read: Some(false),
                            subject: None
                        }),
                    }]
                ));
                Ok(BatchResults::Updated(vec![Err(
                    batch::ItemError::InvalidChangeKey,
                )]))
            },
        )
        .await
        .unwrap();
        assert!(result.contains("ErrorInvalidChangeKey"));
        assert!(!result.contains("NoError"));
    }

    #[tokio::test]
    async fn update_returns_only_committed_keys_in_request_order() {
        let body = update(&["missing", "a&amp;b", "one", "two"]);
        let xml = process(
            body.as_bytes(),
            42,
            async |_| {
                let mut state = snapshot();
                state.items.extend([item("two"), item("a&b")]);
                Ok(state)
            },
            async |actions| {
                assert_eq!(
                    actions.iter().map(|m| m.id).collect::<Vec<_>>(),
                    ["a&b", "one", "two"]
                );
                Ok(BatchResults::Updated(vec![
                    Ok(updated("a&b", "k\"<&")),
                    Err(batch::ItemError::InvalidChangeKey),
                    Ok(updated("two", "v9")),
                ]))
            },
        )
        .await
        .unwrap();
        validate_response(xml.as_bytes(), Operation::UpdateItem).unwrap();
        let messages: Vec<_> = xml.split("<m:UpdateItemResponseMessage ").skip(1).collect();
        assert_eq!(messages.len(), 4);
        assert!(messages[0].contains("ErrorItemNotFound"));
        assert!(messages[1].contains(
            r#"<m:Items><t:Message><t:ItemId Id="a&amp;b" ChangeKey="k&#34;&lt;&amp;"/></t:Message></m:Items>"#
        ));
        assert!(messages[2].contains("ErrorInvalidChangeKey"));
        assert!(messages[3].contains(r#"<t:ItemId Id="two" ChangeKey="v9"/>"#));
        assert_eq!(xml.matches("<t:ItemId ").count(), 2);
        assert!(!xml.contains("v1"));
    }

    #[tokio::test]
    async fn update_rejects_missing_extra_foreign_or_invalid_receipts() {
        let body = update(&["one"]);
        assert_eq!(
            process(
                body.as_bytes(),
                42,
                async |_| Ok(snapshot()),
                async |_| Ok(BatchResults::Status(vec![Ok(())])),
            )
            .await,
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        );
        for outcomes in [
            vec![],
            vec![Ok(updated("one", "v2")), Ok(updated("two", "v2"))],
            vec![Ok(UpdatedItem {
                mailbox_id: 7,
                ..updated("one", "v2")
            })],
            vec![Ok(updated("other", "v2"))],
            vec![Ok(updated("one", ""))],
            vec![Ok(updated("one", "bad key"))],
            vec![Ok(updated("one", &"k".repeat(1025)))],
        ] {
            assert_eq!(
                process(
                    body.as_bytes(),
                    42,
                    async |_| Ok(snapshot()),
                    async move |_| Ok(BatchResults::Updated(outcomes)),
                )
                .await,
                Err(StatusCode::INTERNAL_SERVER_ERROR)
            );
        }
    }

    #[tokio::test]
    async fn only_update_accepts_a_confirmed_no_op_key() {
        async fn execute(_: &[batch::Mutation<'_>]) -> Result<BatchResults, DispatchError> {
            Ok(BatchResults::Updated(vec![Ok(updated("one", "v1"))]))
        }
        let xml = process(
            update(&["one"]).as_bytes(),
            42,
            async |_| Ok(snapshot()),
            execute,
        )
        .await
        .unwrap();
        assert!(xml.contains(r#"<t:ItemId Id="one" ChangeKey="v1"/>"#));
        assert_eq!(
            process(
                delete(ONE).as_bytes(),
                42,
                async |_| Ok(snapshot()),
                execute
            )
            .await,
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        );
    }

    #[tokio::test]
    async fn missing_or_extra_outcomes_and_host_failures_cannot_report_success() {
        let body = delete(ONE);
        let denied = process(
            body.as_bytes(),
            42,
            async |_| Err(DispatchError::Forbidden),
            never_execute,
        )
        .await;
        assert_eq!(denied, Err(StatusCode::FORBIDDEN));
        for (outcomes, status) in [
            (Ok(vec![]), StatusCode::INTERNAL_SERVER_ERROR),
            (Ok(vec![Ok(()), Ok(())]), StatusCode::INTERNAL_SERVER_ERROR),
            (
                Err(DispatchError::Unavailable),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                Err(DispatchError::Internal),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ] {
            let result = process(
                body.as_bytes(),
                42,
                async |_| Ok(snapshot()),
                async move |_| outcomes.map(BatchResults::Status),
            )
            .await;
            let response = reply(result, &context(), REQUEST_ID);
            assert_eq!(response.status(), status);
            assert!(response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty());
        }
    }
}
