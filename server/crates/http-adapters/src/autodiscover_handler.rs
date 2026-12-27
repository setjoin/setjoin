//! Opt-in Autodiscover adapter for a single, already authorized mailbox.
#![forbid(unsafe_code)]

use crate::Body;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use quick_xml::events::{attributes::Attributes, Event};
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::NsReader;
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_http_wire::autodiscover::{self, AutodiscoverError, Settings, MAX_BODY_BYTES};
use setjoin_http_wire::autodiscover_conformance::{self as v2, Protocol};
use setjoin_http_wire::input::read_body;

#[derive(Default)]
pub struct AutodiscoverHandler {
    pub enabled: bool,
}

impl AutodiscoverHandler {
    /// Supply the host's verified principal and settings for that same mailbox.
    /// Never select settings using the request address or Host header.
    pub async fn handle(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        principal: Option<&MailboxPrincipal>,
        settings: &Settings<'_>,
    ) -> Response<Body> {
        self.respond(request, principal.map(|_| settings)).await
    }

    async fn respond(
        &self,
        mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        authorized_settings: Option<&Settings<'_>>,
    ) -> Response<Body> {
        let json = v2::is_v2_path(request.uri().path());
        if !self.enabled {
            return response(Err(StatusCode::NOT_FOUND), json);
        }
        let Some(settings) = authorized_settings else {
            return response(Err(StatusCode::UNAUTHORIZED), json);
        };
        let result = if json {
            if request.method() == Method::GET {
                discovery_json(request.uri(), settings)
            } else {
                Err(StatusCode::METHOD_NOT_ALLOWED)
            }
        } else if request.method() != Method::POST {
            Err(StatusCode::METHOD_NOT_ALLOWED)
        } else if !xml_content_type(request.headers()) {
            Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)
        } else {
            match read_body(&mut request, MAX_BODY_BYTES).await {
                Ok(body) => dispatch(&body, settings),
                Err(413) => Err(StatusCode::PAYLOAD_TOO_LARGE),
                Err(_) => Err(StatusCode::BAD_REQUEST),
            }
        };
        response(result, json)
    }
}

fn discovery_json(uri: &hyper::Uri, settings: &Settings<'_>) -> Result<String, StatusCode> {
    settings
        .validate()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let protocol =
        v2::parse_v2_request(uri.path(), uri.query().unwrap_or_default(), settings.email).map_err(
            |error| match error {
                v2::Error::OutOfScope => StatusCode::NOT_FOUND,
                _ => StatusCode::BAD_REQUEST,
            },
        )?;
    let external = settings.external;
    let (name, url) = match protocol {
        Protocol::Ews => ("EWS", external.ews_url),
        Protocol::Oab => ("OAB", external.oab_url),
        Protocol::MapiHttp => ("MapiHttp", external.mapi_mail_store_url),
        Protocol::ActiveSync | Protocol::AutodiscoverV1 => return Err(StatusCode::NOT_FOUND),
    };
    let body = serde_json::json!({"Protocol": name, "Url": url}).to_string();
    if body.len() > v2::MAX_JSON_BYTES {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    Ok(body)
}

fn response(result: Result<String, StatusCode>, json: bool) -> Response<Body> {
    let (status, body) = match result {
        Ok(body) => (StatusCode::OK, Bytes::from(body)),
        Err(status) => (status, Bytes::new()),
    };
    let mut response = Response::new(Full::new(body).map_err(|never| match never {}).boxed());
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == StatusCode::OK {
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static(if json {
                "application/json"
            } else {
                "text/xml; charset=utf-8"
            }),
        );
    } else if status == StatusCode::UNAUTHORIZED {
        headers.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        );
    } else if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(
            ALLOW,
            HeaderValue::from_static(if json { "GET" } else { "POST" }),
        );
    }
    response
}

fn xml_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let Some(value) = values.next().and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let (mime, charset) = match value.split_once(';') {
        Some((mime, param)) => (mime, Some(param.trim())),
        None => (value, None),
    };
    values.next().is_none()
        && (mime.trim().eq_ignore_ascii_case("text/xml")
            || mime.trim().eq_ignore_ascii_case("application/xml"))
        && charset.is_none_or(|p| {
            p.eq_ignore_ascii_case("charset=utf-8") || p.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
}

fn dispatch(body: &[u8], settings: &Settings<'_>) -> Result<String, StatusCode> {
    // A SOAP envelope is outside the POX grammar. Never retry forbidden
    // markup, an unsupported POX schema or an invalid POX mailbox.
    let (mailbox, soap) = match autodiscover::parse_pox_request(body) {
        Ok(pox) => (pox.email, false),
        Err(AutodiscoverError::InvalidXml) => {
            let xml = std::str::from_utf8(body).map_err(|_| StatusCode::BAD_REQUEST)?;
            (soap_mailbox(xml).ok_or(StatusCode::BAD_REQUEST)?, true)
        }
        Err(_) => return Err(StatusCode::BAD_REQUEST),
    };
    let Some((local, domain)) = mailbox.split_once('@') else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if !settings
        .email
        .split_once('@')
        .is_some_and(|(user, host)| user == local && host.eq_ignore_ascii_case(domain))
    {
        return Err(StatusCode::NOT_FOUND);
    }

    // Both builders validate every internal and external DNS name and HTTPS URL.
    if soap {
        autodiscover::build_get_user_settings_response(settings)
    } else {
        autodiscover::build_pox_response(settings)
    }
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

const SOAP: &[u8] = b"http://schemas.xmlsoap.org/soap/envelope/";
const ADDRESSING: &[u8] = b"http://www.w3.org/2005/08/addressing";
const DISCOVERY: &[u8] = b"http://schemas.microsoft.com/exchange/2010/Autodiscover";
const ACTION: &str =
    "http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/GetUserSettings";

fn xml_chars(text: &str) -> bool {
    text.chars().all(|c| {
        matches!(c, '\t' | '\r' | '\n') || (c >= ' ' && !matches!(c, '\u{fffe}' | '\u{ffff}'))
    })
}

// The wire crate builds SOAP requests but only parses POX. Consume the
// single-user SOAP 1.1 grammar in order, including the end of the document.
fn soap_mailbox(xml: &str) -> Option<String> {
    if xml.contains("<!") || !xml_chars(xml) {
        return None;
    }
    let mut soap = Soap {
        reader: NsReader::from_str(xml),
        event: Event::Eof,
    };
    soap.reader.config_mut().trim_text(true);
    soap.advance()?;
    if let Event::Decl(decl) = &soap.event {
        if decl.version().ok()?.as_ref() != b"1.0" {
            return None;
        }
        let mut standalone = false;
        let attrs = Attributes::new(std::str::from_utf8(decl).ok()?, "xml".len());
        for attr in attrs.skip(1) {
            let attr = attr.ok()?;
            match (attr.key.as_ref(), attr.value.as_ref()) {
                (b"encoding", enc) if !standalone && enc.eq_ignore_ascii_case(b"utf-8") => {}
                (b"standalone", b"yes" | b"no") => standalone = true,
                _ => return None,
            }
        }
        soap.advance()?;
    }
    soap.open(SOAP, b"Envelope")?;
    if soap.at(SOAP, b"Header") {
        soap.advance()?;
        if soap.at(DISCOVERY, b"RequestedServerVersion") {
            soap.field()?;
        }
        if soap.at(ADDRESSING, b"Action") && soap.field()? != ACTION {
            return None;
        }
        if soap.at(ADDRESSING, b"To") {
            soap.field()?; // Never used as a service endpoint.
        }
        soap.close()?;
    }
    soap.open(SOAP, b"Body")?;
    soap.open(DISCOVERY, b"GetUserSettingsRequestMessage")?;
    soap.open(DISCOVERY, b"Request")?;
    soap.open(DISCOVERY, b"Users")?;
    soap.open(DISCOVERY, b"User")?;
    if !soap.at(DISCOVERY, b"Mailbox") {
        return None;
    }
    let mailbox = soap.field()?;
    soap.close()?; // User
    soap.close()?; // Users
    soap.open(DISCOVERY, b"RequestedSettings")?;
    if !soap.at(DISCOVERY, b"Setting") {
        return None;
    }
    while soap.at(DISCOVERY, b"Setting") {
        soap.field()?;
    }
    soap.close()?; // RequestedSettings
    soap.close()?; // Request
    soap.close()?; // GetUserSettingsRequestMessage
    soap.close()?; // Body
    soap.close()?; // Envelope
    matches!(soap.event, Event::Eof).then_some(mailbox)
}

struct Soap<'a> {
    reader: NsReader<&'a [u8]>,
    event: Event<'a>,
}

impl Soap<'_> {
    fn advance(&mut self) -> Option<()> {
        self.event = self.reader.read_event().ok()?;
        if let Event::Start(tag) = &self.event {
            for attr in tag.attributes() {
                let attr = attr.ok()?;
                if attr.key.as_namespace_binding().is_some() {
                    if attr.value.contains(&b'<') || attr.value.contains(&b'&') {
                        return None;
                    }
                    continue;
                }
                let (ns, name) = self.reader.resolver().resolve_attribute(attr.key);
                if ns != ResolveResult::Bound(Namespace(SOAP))
                    || name.as_ref() != b"mustUnderstand"
                    || !matches!(attr.value.as_ref(), b"0" | b"1")
                {
                    return None;
                }
            }
        }
        Some(())
    }

    fn at(&self, namespace: &[u8], name: &[u8]) -> bool {
        let Event::Start(tag) = &self.event else {
            return false;
        };
        let (ns, local) = self.reader.resolver().resolve_element(tag.name());
        ns == ResolveResult::Bound(Namespace(namespace)) && local.as_ref() == name
    }

    fn open(&mut self, namespace: &[u8], name: &[u8]) -> Option<()> {
        self.at(namespace, name).then_some(())?;
        self.advance()
    }

    fn close(&mut self) -> Option<()> {
        // NsReader checks that each closing name matches its opening name.
        matches!(self.event, Event::End(_)).then_some(())?;
        self.advance()
    }

    fn field(&mut self) -> Option<String> {
        let Event::Start(tag) = &self.event else {
            return None;
        };
        let raw = self.reader.read_text(tag.name()).ok()?;
        let text = std::str::from_utf8(&raw).ok()?.trim_ascii();
        if text.is_empty() || text.contains('<') || text.contains("]]>") {
            return None;
        }
        let value = quick_xml::escape::unescape(text).ok()?;
        if !xml_chars(&value) {
            return None;
        }
        self.advance()?;
        Some(value.into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use autodiscover::Endpoints;
    use http_body_util::StreamBody;
    use hyper::body::Frame;

    async fn authorized(
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        settings: &Settings<'_>,
    ) -> Response<Body> {
        AutodiscoverHandler { enabled: true }
            .respond(request, Some(settings))
            .await
    }

    fn settings() -> Settings<'static> {
        let endpoints = Endpoints {
            server: "mail.example.org",
            ews_url: "https://mail.example.org/EWS/Exchange.asmx",
            oab_url: "https://mail.example.org/OAB/",
            mapi_mail_store_url: "https://mail.example.org/mapi/emsmdb/",
            mapi_address_book_url: "https://mail.example.org/mapi/nspi/",
        };
        Settings {
            email: "Sam&Co@example.org",
            display_name: "Sam & Co",
            internal: endpoints,
            external: endpoints,
        }
    }

    const POX: &str = "<Autodiscover><Request><EMailAddress>Sam&amp;Co@EXAMPLE.ORG</EMailAddress>\
        <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a\
        </AcceptableResponseSchema></Request></Autodiscover>";

    fn soap() -> String {
        autodiscover::build_get_user_settings_request(
            settings().email,
            "https://mail.example.org/autodiscover/autodiscover.svc",
        )
        .unwrap()
    }

    fn post(xml: impl Into<Bytes>) -> Request<Full<Bytes>> {
        Request::post("/")
            .header(CONTENT_TYPE, "text/xml")
            .body(Full::new(xml.into()))
            .unwrap()
    }

    async fn refused(response: Response<Body>, status: StatusCode) {
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert!(response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    #[tokio::test]
    async fn json_distinguishes_invalid_server_and_request_mailboxes() {
        let get = |email: &str| {
            Request::get(format!(
                "/autodiscover/autodiscover.json?Email={email}&Protocol=EWS"
            ))
            .body(Full::new(Bytes::new()))
            .unwrap()
        };
        let mut bad = settings();
        bad.email = "Sam@localhost";
        for email in ["Sam%26Co%40example.org", "Sam%40localhost"] {
            refused(
                authorized(get(email), &bad).await,
                StatusCode::INTERNAL_SERVER_ERROR,
            )
            .await;
        }
        refused(
            authorized(get("Sam%40localhost"), &settings()).await,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }

    #[tokio::test]
    async fn requires_mailbox_proof_before_validating_or_serving_settings() {
        let settings = settings();
        let hidden = AutodiscoverHandler::default()
            .handle(post(POX), None, &settings)
            .await;
        assert!(!hidden.headers().contains_key(WWW_AUTHENTICATE));
        refused(hidden, StatusCode::NOT_FOUND).await;

        let handler = AutodiscoverHandler { enabled: true };
        for request in [
            Request::new(Full::new(Bytes::new())),
            post(POX),
            post(soap()),
        ] {
            let reply = handler.handle(request, None, &settings).await;
            assert_eq!(
                reply.headers()[WWW_AUTHENTICATE],
                "Negotiate, Bearer realm=\"mailserver\""
            );
            refused(reply, StatusCode::UNAUTHORIZED).await;
        }
    }

    #[tokio::test]
    async fn disabled_precedes_method_headers_and_body() {
        let disabled = AutodiscoverHandler::default();
        let request = Request::new(Full::new(Bytes::from(vec![0; MAX_BODY_BYTES + 1])));
        refused(
            disabled.respond(request, Some(&settings())).await,
            StatusCode::NOT_FOUND,
        )
        .await;
        refused(
            disabled.respond(post(POX), Some(&settings())).await,
            StatusCode::NOT_FOUND,
        )
        .await;
        let response = authorized(Request::new(Full::new(Bytes::new())), &settings()).await;
        assert_eq!(response.headers()[ALLOW], "POST");
        refused(response, StatusCode::METHOD_NOT_ALLOWED).await;
    }

    #[tokio::test]
    async fn dispatches_pox_and_namespaced_soap_to_wire_builders() {
        let s = settings();
        for (xml, mime, expected) in [
            (
                POX.to_owned(),
                "Application/XML; charset=\"UTF-8\"",
                autodiscover::build_pox_response(&s),
            ),
            (
                soap(),
                "text/xml; charset=utf-8",
                autodiscover::build_get_user_settings_response(&s),
            ),
            (
                soap()
                    .replace("<s:", "<env:")
                    .replace("</s:", "</env:")
                    .replace(" s:", " env:")
                    .replace("xmlns:s=", "xmlns:env="),
                "application/xml",
                autodiscover::build_get_user_settings_response(&s),
            ),
        ] {
            let mut request = post(xml);
            request
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(mime));
            let response = authorized(request, &s).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[CONTENT_TYPE], "text/xml; charset=utf-8");
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                expected.unwrap()
            );
        }
    }

    #[tokio::test]
    async fn requires_one_xml_media_type_and_utf8() {
        for values in [
            vec![],
            vec!["text/plain"],
            vec!["text/xml-extra"],
            vec!["application/soap+xml"],
            vec!["text/xml, application/xml"],
            vec!["application/xml; charset=utf-16"],
            vec!["text/xml; charset=utf-8; charset=utf-8"],
            vec!["text/xml", "application/xml"],
        ] {
            let mut request = post(POX);
            request.headers_mut().remove(CONTENT_TYPE);
            for value in values {
                request
                    .headers_mut()
                    .append(CONTENT_TYPE, HeaderValue::from_static(value));
            }
            refused(
                authorized(request, &settings()).await,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn bounds_data_across_frames_and_discards_partial_reads() {
        let mut exact = POX.as_bytes().to_vec();
        exact.resize(MAX_BODY_BYTES, b' ');
        let response = authorized(post(exact.clone()), &settings()).await;
        assert_eq!(response.status(), StatusCode::OK);
        for (last, status) in [
            (
                Ok(Frame::data(Bytes::from_static(b" "))),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (Err("private diagnostic"), StatusCode::BAD_REQUEST),
        ] {
            let frames =
                futures_util::stream::iter([Ok(Frame::data(Bytes::from(exact.clone()))), last]);
            let request = Request::post("/")
                .header(CONTENT_TYPE, "text/xml")
                .body(StreamBody::new(frames))
                .unwrap();
            refused(authorized(request, &settings()).await, status).await;
        }
    }

    #[tokio::test]
    async fn rejects_declarations_and_malformed_or_ambiguous_requests() {
        let soap = soap();
        let dtd = "<!DOCTYPE x [<!ENTITY x SYSTEM 'https://example.org/entity'>]>";
        for xml in [
            format!("{dtd}{POX}"),
            soap.replace("<s:Envelope", &format!("{dtd}<s:Envelope")),
            soap.replace("utf-8", "utf-8\" encoding=\"utf-16"),
            soap.replace("Exchange2013", "Exchange\0"),
            soap.replace("Exchange2013", "Exchange&#x1;"),
            soap.replace("Sam&amp;Co", "&x;"),
            soap.replace("Sam&amp;Co", "<Other>Sam&amp;Co</Other>"),
            soap.replace(ACTION, "urn:other"),
            soap.replace("2010/Autodiscover", "2010/unrelated"),
            soap.replace("GetUserSettingsRequestMessage", "OtherRequest"),
            soap.replace(
                "</User>",
                "</User><User><Mailbox>other@example.org</Mailbox></User>",
            ),
            soap.replace("</s:Body>", ""),
            format!("{soap}{soap}"),
            format!("{POX}{soap}"),
            POX.replace("2006a", "2006b"),
            String::new(),
        ] {
            refused(
                authorized(post(xml), &settings()).await,
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn never_returns_settings_for_another_mailbox_or_invalid_endpoints() {
        for xml in [POX.to_owned(), soap()] {
            let other = xml.replace("Sam&amp;Co", "sam&amp;Co");
            refused(
                authorized(post(other), &settings()).await,
                StatusCode::NOT_FOUND,
            )
            .await;
            let mut bad_server = settings();
            bad_server.internal.server = "192.0.2.1";
            let mut bad_url = settings();
            bad_url.external.mapi_address_book_url = "https://[2001:db8::1]/mapi/nspi/";
            for bad in [bad_server, bad_url] {
                refused(
                    authorized(post(xml.clone()), &bad).await,
                    StatusCode::INTERNAL_SERVER_ERROR,
                )
                .await;
            }
        }
    }
}
