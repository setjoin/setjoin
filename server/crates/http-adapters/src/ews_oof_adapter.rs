//! Unmounted SOAP 1.1 adapter. The host supplies the verified mailbox and
//! authorizes every requested target before reading or changing its data.
#![forbid(unsafe_code)]

use crate::{ews_handler::decode_xml_reference, Body, RequestContext};
use hyper::header::{self, HeaderValue};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use quick_xml::events::Event;
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::NsReader;
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_http_wire::{
    ews_availability, ews_conversation, ews_create_item, ews_dispatch, ews_oof_settings,
    ews_soap::{self, SoapError},
    ews_subscription, input, response,
};

#[derive(Default)]
pub struct EwsOofAdapter {
    pub enabled: bool,
}

pub enum EwsRequest<'a> {
    Oof(ews_oof_settings::Request<'a>),
    Subscription(SubscriptionRequest),
    Availability(ews_availability::AvailabilityRequest),
    Conversation(ews_conversation::Request),
    CreateItem(ews_create_item::Request),
}

/// Opaque identifiers and watermarks are scoped to the supplied principal.
/// Only the host can resolve them to an authorized change stream.
pub enum SubscriptionRequest {
    Subscribe {
        delivery: Delivery,
        folders: Folders,
        events: Vec<String>,
        watermark: Option<String>,
    },
    GetEvents {
        subscription_id: String,
        watermark: String,
    },
    GetStreamingEvents {
        subscription_ids: Vec<String>,
        connection_timeout_minutes: u16,
    },
    Unsubscribe {
        subscription_id: String,
    },
}

pub enum Folders {
    All,
    Selected(Vec<ews_conversation::FolderId>),
}

/// Streaming connection timeouts arrive with GetStreamingEvents. Push URL
/// validation covers syntax only. Delivery must pin public DNS and forbid redirects.
pub enum Delivery {
    Pull {
        timeout_minutes: u16,
    },
    Streaming,
    Push {
        callback_url: String,
        status_frequency_minutes: u16,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DispatchError {
    Forbidden,
    Unavailable,
    Internal,
}

impl EwsOofAdapter {
    /// Return the wire encoder's complete SOAP response on success. The
    /// dispatch function must check permissions for every mailbox, sender,
    /// folder, item and subscription against the verified principal.
    pub async fn handle(
        &self,
        request: Request<Body>,
        principal: Option<&MailboxPrincipal>,
        ctx: &RequestContext,
        request_id: &str,
        dispatch: impl AsyncFnOnce(&MailboxPrincipal, EwsRequest<'_>) -> Result<String, DispatchError>,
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
        authenticated(request, ctx, request_id, async move |operation| {
            dispatch(principal, operation).await
        })
        .await
    }
}

fn soap_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(value) = values.next().and_then(|v| v.to_str().ok()) else {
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

async fn authenticated(
    mut request: Request<Body>,
    ctx: &RequestContext,
    request_id: &str,
    dispatch: impl AsyncFnOnce(EwsRequest<'_>) -> Result<String, DispatchError>,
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
        Err(_) => return reject(StatusCode::BAD_REQUEST),
    };
    // Escaped OOF messages borrow these buffers through dispatch.
    let mut replies = Default::default();
    let operation = match decode(&body, &mut replies) {
        Ok(operation) => operation,
        Err(status) => return reject(status),
    };
    let xml = match dispatch(operation).await {
        Ok(xml) if !xml.is_empty() && xml.len() <= ews_soap::MAX_BODY_BYTES => xml,
        Err(DispatchError::Forbidden) => return reject(StatusCode::FORBIDDEN),
        Err(DispatchError::Unavailable) => return reject(StatusCode::SERVICE_UNAVAILABLE),
        Err(DispatchError::Internal) | Ok(_) => return reject(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let mut reply = response::plain_response(xml, StatusCode::OK, ctx.identity.proto, request_id);
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/xml; charset=utf-8"),
    );
    reply
}

const SOAP: &[u8] = b"http://schemas.xmlsoap.org/soap/envelope/";
const MESSAGES: &[u8] = b"http://schemas.microsoft.com/exchange/services/2006/messages";
const TYPES: &[u8] = b"http://schemas.microsoft.com/exchange/services/2006/types";
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const MAX_ATTRIBUTES: usize = 64;
const MAX_SUBSCRIPTION_IDS: usize = 100;
const MAX_FOLDERS: usize = 100;

fn decode<'a>(body: &'a [u8], replies: &'a mut [String; 2]) -> Result<EwsRequest<'a>, StatusCode> {
    use ews_soap::Operation::*;
    let operation = match ews_dispatch::classify(body) {
        Ok(operation) => operation,
        Err(ews_dispatch::Error::Soap(SoapError::UnsupportedOperation)) => {
            return Err(StatusCode::NOT_IMPLEMENTED)
        }
        Err(ews_dispatch::Error::Soap(SoapError::TooLarge)) => {
            return Err(StatusCode::PAYLOAD_TOO_LARGE)
        }
        Err(_) => return Err(BAD),
    };
    match operation {
        GetUserOofSettings | SetUserOofSettings => {
            ews_oof_settings::decode_request_with_buffers(body, replies)
                .map(EwsRequest::Oof)
                .map_err(|_| BAD)
        }
        GetUserAvailability => ews_availability::decode_request(body)
            .map(EwsRequest::Availability)
            .map_err(|_| BAD),
        FindConversation | GetConversationItems => ews_conversation::decode_request(body)
            .map(EwsRequest::Conversation)
            .map_err(|_| BAD),
        CreateItem | SendItem => ews_create_item::decode_request(body)
            .map(EwsRequest::CreateItem)
            .map_err(|_| BAD),
        Subscribe | Unsubscribe | GetEvents | GetStreamingEvents => {
            let mut xml = Soap::body(std::str::from_utf8(body).map_err(|_| BAD)?)?;
            xml.subscription().map(EwsRequest::Subscription)
        }
        _ => Err(StatusCode::NOT_IMPLEMENTED),
    }
}

// The subscription wire module owns cursor state. Its SOAP grammar here has
// a fixed maximum depth of six, including Envelope and empty folder elements.
struct Soap<'a> {
    reader: NsReader<&'a [u8]>,
    event: Event<'a>,
}

impl<'a> Soap<'a> {
    fn body(text: &'a str) -> Result<Self, StatusCode> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut reader = NsReader::from_str(text);
        reader.config_mut().expand_empty_elements = true;
        reader
            .resolver_mut()
            .set_max_declarations_per_element(MAX_ATTRIBUTES);
        let mut xml = Self {
            reader,
            event: Event::Eof,
        };
        xml.advance()?;
        if matches!(xml.event, Event::Decl(_)) {
            xml.advance()?;
        }
        xml.open(SOAP, b"Envelope")?;
        if xml.name(SOAP) == Some(b"Header") {
            xml.open(SOAP, b"Header")?;
            if xml.name(TYPES) == Some(b"RequestServerVersion") {
                xml.attribute(b"Version")?.ok_or(BAD)?;
                xml.advance()?;
                xml.close()?;
            }
            xml.close()?;
        }
        xml.open(SOAP, b"Body")?;
        Ok(xml)
    }

    fn advance(&mut self) -> Result<(), StatusCode> {
        // Skip indentation without trimming opaque IDs or callback URLs.
        loop {
            self.event = self.reader.read_event().map_err(|_| BAD)?;
            if !matches!(&self.event, Event::Text(t) if t.iter().all(u8::is_ascii_whitespace)) {
                return Ok(());
            }
        }
    }

    fn name(&self, namespace: &[u8]) -> Option<&[u8]> {
        let Event::Start(tag) = &self.event else {
            return None;
        };
        let (ns, local) = self.reader.resolver().resolve_element(tag.name());
        (ns == ResolveResult::Bound(Namespace(namespace))).then_some(local.into_inner())
    }

    fn attribute(&self, allowed: &[u8]) -> Result<Option<String>, StatusCode> {
        let Event::Start(tag) = &self.event else {
            return Err(BAD);
        };
        let mut value = None;
        for (index, attr) in tag.attributes().enumerate() {
            let attr = attr.map_err(|_| BAD)?;
            let raw = attr.value.as_ref();
            if index >= MAX_ATTRIBUTES
                || raw.len() > 1024
                || raw.contains(&b'&')
                || raw.contains(&b'<')
            {
                return Err(BAD);
            }
            if attr.key.as_namespace_binding().is_some() {
                if raw.iter().any(u8::is_ascii_whitespace) {
                    return Err(BAD);
                }
                continue;
            }
            if attr.key.as_ref() != allowed
                || value.is_some()
                || raw.is_empty()
                || !raw.iter().all(u8::is_ascii_graphic)
            {
                return Err(BAD);
            }
            value = Some(std::str::from_utf8(raw).map_err(|_| BAD)?.to_owned());
        }
        Ok(value)
    }

    fn check_start(&self, ns: &[u8], name: &[u8]) -> Result<(), StatusCode> {
        if self.name(ns) != Some(name) {
            return Err(BAD);
        }
        self.attribute(b"")?;
        Ok(())
    }

    fn open(&mut self, ns: &[u8], name: &[u8]) -> Result<(), StatusCode> {
        self.check_start(ns, name)?;
        self.advance()
    }

    fn close(&mut self) -> Result<(), StatusCode> {
        if !matches!(self.event, Event::End(_)) {
            return Err(BAD);
        }
        self.advance()
    }

    fn field(&mut self, ns: &[u8], name: &[u8]) -> Result<String, StatusCode> {
        self.open(ns, name)?;
        let Event::Text(text) = &self.event else {
            return Err(BAD);
        };
        let raw = std::str::from_utf8(text).map_err(|_| BAD)?;
        if raw.is_empty()
            || raw.len() > 2048
            || raw.contains('&')
            || raw.contains("]]>")
            || !raw.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(BAD);
        }
        let value = raw.to_owned();
        self.advance()?;
        self.close()?;
        Ok(value)
    }

    fn push_callback_url(&mut self) -> Result<String, StatusCode> {
        self.check_start(TYPES, b"URL")?;
        let mut url = String::new();
        loop {
            // Indentation skipping would erase whitespace between references.
            self.event = self.reader.read_event().map_err(|_| BAD)?;
            let mut utf8 = [0; 4];
            let part: &str = match &self.event {
                Event::Text(text) => std::str::from_utf8(text).map_err(|_| BAD)?,
                Event::GeneralRef(reference) => {
                    decode_xml_reference(reference)?.encode_utf8(&mut utf8)
                }
                Event::End(_) => break,
                _ => return Err(BAD),
            };
            if part.len() > ews_subscription::MAX_CALLBACK_URL_BYTES - url.len() {
                return Err(BAD);
            }
            url.push_str(part);
        }
        self.close()?;
        ews_subscription::validate_push_callback_url(&url).map_err(|_| BAD)?;
        Ok(url)
    }

    fn minutes(&mut self, ns: &[u8], name: &[u8], max: u16) -> Result<u16, StatusCode> {
        let text = self.field(ns, name)?;
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BAD);
        }
        text.parse::<u16>()
            .ok()
            .filter(|n| (1..=max).contains(n))
            .ok_or(BAD)
    }

    fn subscription(&mut self) -> Result<SubscriptionRequest, StatusCode> {
        self.attribute(b"")?;
        let request = match self.name(MESSAGES).ok_or(BAD)? {
            b"Subscribe" => {
                self.advance()?;
                self.subscribe()?
            }
            b"Unsubscribe" => {
                self.advance()?;
                SubscriptionRequest::Unsubscribe {
                    subscription_id: self.field(MESSAGES, b"SubscriptionId")?,
                }
            }
            b"GetEvents" => {
                self.advance()?;
                SubscriptionRequest::GetEvents {
                    subscription_id: self.field(MESSAGES, b"SubscriptionId")?,
                    watermark: self.field(MESSAGES, b"Watermark")?,
                }
            }
            b"GetStreamingEvents" => {
                self.advance()?;
                self.open(MESSAGES, b"SubscriptionIds")?;
                let mut subscription_ids = Vec::new();
                while self.name(TYPES) == Some(b"SubscriptionId") {
                    if subscription_ids.len() >= MAX_SUBSCRIPTION_IDS {
                        return Err(BAD);
                    }
                    let id = self.field(TYPES, b"SubscriptionId")?;
                    if subscription_ids.contains(&id) {
                        return Err(BAD);
                    }
                    subscription_ids.push(id);
                }
                if subscription_ids.is_empty() {
                    return Err(BAD);
                }
                self.close()?;
                SubscriptionRequest::GetStreamingEvents {
                    subscription_ids,
                    connection_timeout_minutes: self.minutes(MESSAGES, b"ConnectionTimeout", 30)?,
                }
            }
            _ => return Err(BAD),
        };
        self.close()?; // operation
        self.close()?; // Body
        self.close()?; // Envelope
        matches!(self.event, Event::Eof)
            .then_some(request)
            .ok_or(BAD)
    }

    fn subscribe(&mut self) -> Result<SubscriptionRequest, StatusCode> {
        enum Kind {
            Pull,
            Push,
            Streaming,
        }
        let kind = match self.name(MESSAGES).ok_or(BAD)? {
            b"PullSubscriptionRequest" => Kind::Pull,
            b"PushSubscriptionRequest" => Kind::Push,
            b"StreamingSubscriptionRequest" => Kind::Streaming,
            _ => return Err(BAD),
        };
        let all = self.attribute(b"SubscribeToAllFolders")?;
        self.advance()?;
        let folders = match all.as_deref() {
            Some("true" | "1") => Folders::All,
            None | Some("false" | "0") => self.folders()?,
            _ => return Err(BAD),
        };
        self.open(TYPES, b"EventTypes")?;
        let mut events = Vec::new();
        while self.name(TYPES) == Some(b"EventType") {
            let event = self.field(TYPES, b"EventType")?;
            if !matches!(
                event.as_str(),
                "CopiedEvent"
                    | "CreatedEvent"
                    | "DeletedEvent"
                    | "ModifiedEvent"
                    | "MovedEvent"
                    | "NewMailEvent"
                    | "FreeBusyChangedEvent"
            ) || events.contains(&event)
            {
                return Err(BAD);
            }
            events.push(event);
        }
        if events.is_empty() {
            return Err(BAD);
        }
        self.close()?;
        let watermark =
            if !matches!(kind, Kind::Streaming) && self.name(TYPES) == Some(b"Watermark") {
                Some(self.field(TYPES, b"Watermark")?)
            } else {
                None
            };
        let delivery = match kind {
            Kind::Pull => Delivery::Pull {
                timeout_minutes: self.minutes(TYPES, b"Timeout", 1440)?,
            },
            Kind::Push => {
                let status_frequency_minutes = self.minutes(TYPES, b"StatusFrequency", 1440)?;
                let callback_url = self.push_callback_url()?;
                Delivery::Push {
                    callback_url,
                    status_frequency_minutes,
                }
            }
            Kind::Streaming => Delivery::Streaming,
        };
        self.close()?;
        Ok(SubscriptionRequest::Subscribe {
            delivery,
            folders,
            events,
            watermark,
        })
    }

    fn folders(&mut self) -> Result<Folders, StatusCode> {
        use ews_conversation::FolderId;
        self.open(TYPES, b"FolderIds")?;
        let mut folders = Vec::new();
        while let Some(name) = self.name(TYPES) {
            if folders.len() >= MAX_FOLDERS {
                return Err(BAD);
            }
            let id = self.attribute(b"Id")?.ok_or(BAD)?;
            let folder = match name {
                b"FolderId" => FolderId::Folder(id),
                b"DistinguishedFolderId" => FolderId::Distinguished(id),
                _ => return Err(BAD),
            };
            if folders.contains(&folder) {
                return Err(BAD);
            }
            folders.push(folder);
            self.advance()?;
            self.close()?;
        }
        if folders.is_empty() {
            return Err(BAD);
        }
        self.close()?;
        Ok(Folders::Selected(folders))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_projection::{context, REQUEST_ID};
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};

    fn envelope(op: &str) -> String {
        format!(
            "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
             xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
             xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
             <s:Body>{op}</s:Body></s:Envelope>"
        )
    }

    fn post(body: impl Into<Bytes>) -> Request<Body> {
        Request::post("/")
            .header(header::CONTENT_TYPE, "Text/XML; Charset=\"UTF-8\"")
            .body(
                Full::new(body.into())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap()
    }

    async fn refused(request: Request<Body>, status: StatusCode) {
        let reply = authenticated(request, &context(), REQUEST_ID, async |_| {
            panic!("refused request reached dispatch")
        })
        .await;
        assert_eq!(reply.status(), status);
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
    async fn disabled_and_unauthenticated_precede_body_validation() {
        for (adapter, status) in [
            (EwsOofAdapter::default(), StatusCode::NOT_FOUND),
            (EwsOofAdapter { enabled: true }, StatusCode::UNAUTHORIZED),
        ] {
            let reply = adapter
                .handle(
                    post("invalid"),
                    None,
                    &context(),
                    REQUEST_ID,
                    async |_, _| panic!("missing principal reached dispatch"),
                )
                .await;
            assert_eq!(reply.status(), status);
            assert_eq!(
                reply.headers().contains_key(header::WWW_AUTHENTICATE),
                status == StatusCode::UNAUTHORIZED
            );
        }
    }

    #[tokio::test]
    async fn requires_post_and_exactly_one_soap_11_content_type() {
        let mut get = post("");
        *get.method_mut() = Method::GET;
        refused(get, StatusCode::METHOD_NOT_ALLOWED).await;
        for values in [
            &[][..],
            &["application/soap+xml"],
            &["text/xmlx"],
            &["text/xml; charset=utf-16"],
            &["text/xml; charset=utf-8; charset=utf-8"],
            &["text/xml; action=Subscribe"],
            &["text/xml", "text/xml"],
        ] {
            let mut request = post("");
            request.headers_mut().clear();
            for value in values {
                request
                    .headers_mut()
                    .append(header::CONTENT_TYPE, HeaderValue::from_static(value));
            }
            refused(request, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
        }
    }

    const UNSUBSCRIBE: &str =
        "<m:Unsubscribe><m:SubscriptionId>opaque</m:SubscriptionId></m:Unsubscribe>";

    #[tokio::test]
    async fn rejects_any_content_encoding_before_soap_dispatch() {
        for value in ["gzip", "identity", ""] {
            let mut request = post(envelope(UNSUBSCRIBE));
            request
                .headers_mut()
                .insert(header::CONTENT_ENCODING, HeaderValue::from_static(value));
            refused(request, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
        }
    }

    #[test]
    fn accepts_a_utf8_bom_before_the_declaration_or_envelope() {
        let mut replies = Default::default();
        for prefix in ["\u{feff}", "\u{feff}<?xml version='1.0' encoding='UTF-8'?>"] {
            let xml = format!("{prefix}{}", envelope(UNSUBSCRIBE));
            assert!(matches!(
                decode(xml.as_bytes(), &mut replies),
                Ok(EwsRequest::Subscription(SubscriptionRequest::Unsubscribe {
                    subscription_id
                })) if subscription_id == "opaque"
            ));
        }
    }

    #[tokio::test]
    async fn rejects_entities_oversize_deep_and_ambiguous_documents() {
        let xml = envelope(UNSUBSCRIBE);
        let dtd = "<!DOCTYPE x [<!ENTITY remote SYSTEM 'https://example.org/entity'>]>";
        let nested = format!(
            "{}{}",
            "<t:x>".repeat(ews_soap::MAX_DEPTH),
            "</t:x>".repeat(ews_soap::MAX_DEPTH)
        );
        for invalid in [
            format!("{dtd}{}", xml.replace("opaque", "&remote;")),
            xml.replace("opaque", "&remote;"),
            xml.replace("opaque", "a&b"),
            xml.replace("opaque", "opaque&"),
            xml.replace("opaque", " opaque "),
            xml.replace("opaque", &nested),
            xml.replace("opaque", "<!DOCTYPE x>"),
            xml.replace(
                "<s:Body>",
                "<s:Header><t:ExchangeImpersonation/></s:Header><s:Body>",
            ),
            xml.replace(
                "<m:SubscriptionId>",
                "<m:SubscriptionId xmlns:m='urn:other'>",
            ),
            envelope(&format!("{UNSUBSCRIBE}{UNSUBSCRIBE}")),
            format!("{xml}trailing"),
            envelope("<m:CreateItem/>"),
            envelope("<m:GetUserOofSettingsRequest/>"),
        ] {
            refused(post(invalid), BAD).await;
        }
        refused(
            post(vec![b' '; ews_soap::MAX_BODY_BYTES + 1]),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
        refused(
            post(envelope("<m:DeleteItem/>")),
            StatusCode::NOT_IMPLEMENTED,
        )
        .await;
    }

    #[tokio::test]
    async fn dispatches_oof_and_encodes_a_no_store_response() {
        let op = "<m:SetUserOofSettingsRequest>\
            <t:Mailbox><t:Address>a@example.org</t:Address></t:Mailbox>\
            <t:UserOofSettings><t:OofState>Disabled</t:OofState>\
            <t:ExternalAudience>None</t:ExternalAudience></t:UserOofSettings>\
            </m:SetUserOofSettingsRequest>";
        let mut request = post(
            envelope(op)
                .replace("m:", "x:")
                .replace("xmlns:m=", "xmlns:x="),
        );
        request
            .headers_mut()
            .insert("soapaction", HeaderValue::from_static("GetEvents"));
        let reply = authenticated(request, &context(), REQUEST_ID, async |operation| {
            let EwsRequest::Oof(ews_oof_settings::Request::SetUserOofSettings {
                mailbox,
                settings,
            }) = operation
            else {
                panic!("wrong operation")
            };
            assert_eq!(mailbox, "a@example.org");
            assert_eq!(settings.state, ews_oof_settings::OofState::Disabled);
            Ok(ews_oof_settings::encode_set_response())
        })
        .await;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(
            reply.headers()[header::CONTENT_TYPE],
            "text/xml; charset=utf-8"
        );
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(reply.headers()["x-request-id"], REQUEST_ID);
        let bytes = reply.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes, ews_oof_settings::encode_set_response());
    }

    fn set_oof(internal: &str, external: &str) -> String {
        envelope(&format!(
            "<m:SetUserOofSettingsRequest>\
             <t:Mailbox><t:Address>a@example.org</t:Address></t:Mailbox>\
             <t:UserOofSettings><t:OofState>Enabled</t:OofState>\
             <t:ExternalAudience>All</t:ExternalAudience>\
             <t:InternalReply><t:Message>{internal}</t:Message></t:InternalReply>\
             <t:ExternalReply><t:Message>{external}</t:Message></t:ExternalReply>\
             </t:UserOofSettings></m:SetUserOofSettingsRequest>"
        ))
    }

    #[tokio::test]
    async fn optional_oof_headers_preserve_mailbox_framing_and_subscription_rules() {
        let header = "<s:Header><t:RequestServerVersion Version='Exchange2016'/>\
            <t:MailboxCulture>en-US</t:MailboxCulture></s:Header><s:Body>";
        let xml = set_oof("Away", "Back").replace("<s:Body>", header);
        let reply = authenticated(
            post(xml.clone()),
            &context(),
            REQUEST_ID,
            async |operation| {
                assert!(matches!(
                    operation,
                    EwsRequest::Oof(ews_oof_settings::Request::SetUserOofSettings {
                        mailbox: "a@example.org",
                        ..
                    })
                ));
                Ok(ews_oof_settings::encode_set_response())
            },
        )
        .await;
        assert_eq!(reply.status(), StatusCode::OK);
        for invalid in [
            xml.replace("Exchange2016", "Exchange9999"),
            xml.replace(" Version=", " s:mustUnderstand='true' Version="),
            xml.replace("<t:MailboxCulture>", "<t:MailboxCulture s:mustUnderstand='1'>"),
            xml.replace("</s:Header>", "<t:Unknown s:actor='https://[broken]' s:mustUnderstand='1'/></s:Header>"),
            xml.replace("</s:Header>", "<t:Unknown s:actor='urn:bad%1' s:mustUnderstand='0'/></s:Header>"),
            xml.replace("</s:Header>", "<t:Unknown s:actor='http://schemas.xmlsoap.org/soap/actor/next' s:mustUnderstand='1'/></s:Header>"),
            xml.replace("</s:Header>", "<t:ExchangeImpersonation/></s:Header>"),
            xml.replace("t:Mailbox>", "m:Mailbox>"),
            xml.replace("m:SetUserOofSettingsRequest", "t:SetUserOofSettingsRequest"),
            envelope(UNSUBSCRIBE).replace("<s:Body>", header),
        ] {
            refused(post(invalid), BAD).await;
        }
        refused(
            post(envelope("<m:Unsupported/>").replace("<s:Body>", header)),
            StatusCode::NOT_IMPLEMENTED,
        )
        .await;
    }

    #[tokio::test]
    async fn dispatches_both_oof_replies_decoded_once_at_the_utf8_limit() {
        let external = "&#x1F600;".repeat(ews_oof_settings::MAX_REPLY_BYTES / 4);
        let xml = set_oof(
            "&lt;&quot;Away&quot; &amp; &apos;Back&apos;&gt;&#10;&amp;lt;",
            &external,
        );
        let reply = authenticated(post(xml), &context(), REQUEST_ID, async |operation| {
            let EwsRequest::Oof(ews_oof_settings::Request::SetUserOofSettings { settings, .. }) =
                operation
            else {
                panic!("expected SetUserOofSettings")
            };
            tokio::task::yield_now().await;
            assert_eq!(
                settings.internal_reply.unwrap().message,
                "<\"Away\" & 'Back'>\n&lt;"
            );
            assert_eq!(
                settings.external_reply.unwrap().message,
                "\u{1f600}".repeat(ews_oof_settings::MAX_REPLY_BYTES / 4)
            );
            Ok(ews_oof_settings::encode_set_response())
        })
        .await;
        assert_eq!(reply.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn rejects_invalid_or_oversized_oof_replies_before_dispatch() {
        for invalid in ["&unknown;", "&amp", "&#0;", "&#xD800;", "&#x110000;"] {
            refused(post(set_oof("&amp;", invalid)), BAD).await;
        }
        let over = "&#x1F600;".repeat(ews_oof_settings::MAX_REPLY_BYTES / 4) + "x";
        refused(post(set_oof(&over, "&amp;")), BAD).await;
        refused(post(set_oof("&amp;", &over)), BAD).await;
        let mailbox = set_oof("&amp;", "Away").replace("a@example.org", "a&#64;example.org");
        refused(post(mailbox), BAD).await;
    }

    #[test]
    fn decodes_availability_conversation_and_item_fields() {
        let mut replies = Default::default();
        let availability = envelope(
            "<m:GetUserAvailabilityRequest>\
            <m:MailboxDataArray><t:MailboxData><t:Email><t:Address>a@example.org</t:Address>\
            </t:Email></t:MailboxData></m:MailboxDataArray>\
            <t:FreeBusyViewOptions><t:TimeWindow><t:StartTime>2026-01-01T08:00:00</t:StartTime>\
            <t:EndTime>2026-01-01T09:00:00</t:EndTime></t:TimeWindow>\
            </t:FreeBusyViewOptions></m:GetUserAvailabilityRequest>",
        );
        assert!(
            matches!(decode(availability.as_bytes(), &mut replies), Ok(EwsRequest::Availability(req))
            if req.attendees.len() == 1 && req.attendees[0].address == "a@example.org")
        );
        let find = envelope(
            "<m:FindConversation><m:ParentFolderId>\
            <t:DistinguishedFolderId Id='inbox'/></m:ParentFolderId></m:FindConversation>",
        );
        assert!(
            matches!(decode(find.as_bytes(), &mut replies), Ok(EwsRequest::Conversation(
            ews_conversation::Request::FindConversation(req))) if req.parent_folder ==
            ews_conversation::FolderId::Distinguished("inbox".into()))
        );
        let create = envelope(
            "<m:CreateItem MessageDisposition='SaveOnly'><m:Items>\
            <t:Message><t:Subject>Draft</t:Subject></t:Message></m:Items></m:CreateItem>",
        );
        assert!(
            matches!(decode(create.as_bytes(), &mut replies), Ok(EwsRequest::CreateItem(
            ews_create_item::Request::CreateItem { messages, .. })) if messages.len() == 1
            && messages[0].subject.as_deref() == Some("Draft"))
        );
    }

    #[test]
    fn pull_and_poll_keep_opaque_watermarks() {
        let mut replies = Default::default();
        let xml = envelope(
            "<m:Subscribe><m:PullSubscriptionRequest SubscribeToAllFolders='true'>
             <t:EventTypes><t:EventType>CreatedEvent</t:EventType></t:EventTypes>
             <t:Watermark>YWJjZA==</t:Watermark><t:Timeout>10</t:Timeout>
             </m:PullSubscriptionRequest></m:Subscribe>",
        );
        let EwsRequest::Subscription(SubscriptionRequest::Subscribe {
            delivery: Delivery::Pull {
                timeout_minutes: 10,
            },
            folders: Folders::All,
            watermark,
            events,
        }) = decode(xml.as_bytes(), &mut replies).unwrap()
        else {
            panic!("expected a pull subscription")
        };
        assert_eq!(watermark.as_deref(), Some("YWJjZA=="));
        assert_eq!(events, ["CreatedEvent"]);
        assert!(matches!(
            decode(xml.replace(">10<", ">1441<").as_bytes(), &mut replies),
            Err(BAD)
        ));

        let poll = envelope(
            "<m:GetEvents><m:SubscriptionId>id</m:SubscriptionId>
             <m:Watermark>YWJjZA==</m:Watermark></m:GetEvents>",
        );
        let EwsRequest::Subscription(SubscriptionRequest::GetEvents {
            subscription_id,
            watermark,
        }) = decode(poll.as_bytes(), &mut replies).unwrap()
        else {
            panic!("expected a poll")
        };
        assert_eq!(subscription_id, "id");
        assert_eq!(watermark, "YWJjZA==");
    }

    fn push_request(url: &str) -> String {
        envelope(&format!(
            "<m:Subscribe><m:PushSubscriptionRequest>\
            <t:FolderIds><t:DistinguishedFolderId Id='inbox'/></t:FolderIds>\
            <t:EventTypes><t:EventType>NewMailEvent</t:EventType></t:EventTypes>\
            <t:StatusFrequency>5</t:StatusFrequency><t:URL>{url}</t:URL>\
            </m:PushSubscriptionRequest></m:Subscribe>"
        ))
    }

    #[tokio::test]
    async fn push_url_decodes_references_once_and_validates_the_complete_value() {
        let prefix = "https://example.org/events?a=1";
        let tail = "x".repeat(2048 - prefix.len() - 1);
        let full = format!("{prefix}&amp;{tail}");
        for (encoded, expected) in [
            (full.clone(), format!("{prefix}&{tail}")),
            (
                format!("{prefix}&amp;b=2&#38;c=3&#x26;d=&apos;yes&apos;&amp;amp;"),
                format!("{prefix}&b=2&c=3&d='yes'&amp;"),
            ),
        ] {
            let request = post(push_request(&encoded));
            let reply = authenticated(request, &context(), REQUEST_ID, async |operation| {
                let EwsRequest::Subscription(SubscriptionRequest::Subscribe {
                    delivery: Delivery::Push { callback_url, .. },
                    ..
                }) = operation
                else {
                    panic!("expected push subscription")
                };
                assert_eq!(callback_url, expected);
                Ok(envelope(
                    "<m:SubscribeResponse><m:ResponseCode>NoError</m:ResponseCode>\
                     </m:SubscribeResponse>",
                ))
            })
            .await;
            assert_eq!(reply.status(), StatusCode::OK);
        }
        for url in [
            "",
            &format!("{full}&#120;"),
            "https://example.org/?a=1&unknown;b=2",
            "https://example.org/?a=1&amp",
            "https://example.org/?a=1&#xD800;",
            "https://example.org/?a=1&#xA;",
            "https://example.org/?a=1&amp; &#98;=2",
            "https://example.org/?a=1<t:URL/>",
            "https://example.org/?a=1&#35;fragment",
            "https://example.org/&#37;0D",
            "https://example.org/&#x5C;",
            "htt&#112;://example.org/events",
            "https://127&#46;0.0.1/events",
            "https://user&#64;example.org/events",
        ] {
            refused(post(push_request(url)), BAD).await;
        }
        for invalid in [
            push_request(prefix).replace("t:URL", "m:URL"),
            push_request(prefix).replace("NewMailEvent", "NewMail&#69;vent"),
            envelope(UNSUBSCRIBE).replace("opaque", "a&amp;b"),
        ] {
            refused(post(invalid), BAD).await;
        }
    }

    #[test]
    fn checks_subscription_scope_callback_and_timeouts() {
        let mut replies = Default::default();
        let push = push_request("https://example.org/events");
        assert!(
            matches!(decode(push.as_bytes(), &mut replies), Ok(EwsRequest::Subscription(
            SubscriptionRequest::Subscribe { folders: Folders::Selected(ids),
                delivery: Delivery::Push { status_frequency_minutes: 5, .. }, .. }
        )) if ids.len() == 1)
        );
        for bad in [
            push.replace("https:", "http:"),
            push.replace(">5<", ">0<"),
            push.replace("NewMailEvent", "Unknown"),
            push.replace(
                "<m:PushSubscriptionRequest>",
                "<m:PushSubscriptionRequest SubscribeToAllFolders='true'>",
            ),
        ] {
            assert!(matches!(decode(bad.as_bytes(), &mut replies), Err(BAD)));
        }
        let stream = envelope(
            "<m:GetStreamingEvents><m:SubscriptionIds>\
            <t:SubscriptionId>opaque</t:SubscriptionId></m:SubscriptionIds>\
            <m:ConnectionTimeout>30</m:ConnectionTimeout></m:GetStreamingEvents>",
        );
        assert!(matches!(
            decode(stream.as_bytes(), &mut replies),
            Ok(EwsRequest::Subscription(
                SubscriptionRequest::GetStreamingEvents {
                    connection_timeout_minutes: 30,
                    ..
                }
            ))
        ));
        assert!(matches!(
            decode(stream.replace(">30<", ">31<").as_bytes(), &mut replies),
            Err(BAD)
        ));
    }

    #[tokio::test]
    async fn bounds_and_redacts_dispatch_failures() {
        for (result, status) in [
            (Err(DispatchError::Forbidden), StatusCode::FORBIDDEN),
            (
                Err(DispatchError::Unavailable),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                Ok("x".repeat(ews_soap::MAX_BODY_BYTES + 1)),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ] {
            let reply = authenticated(
                post(envelope(UNSUBSCRIBE)),
                &context(),
                REQUEST_ID,
                async move |operation| {
                    let EwsRequest::Subscription(SubscriptionRequest::Unsubscribe {
                        subscription_id,
                    }) = operation
                    else {
                        panic!("expected unsubscribe")
                    };
                    assert_eq!(subscription_id, "opaque");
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
}
