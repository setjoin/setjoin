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
use setjoin_http_wire::{query::decode_query_component, xml_escape};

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

fn json_protocol(uri: &hyper::Uri, email: &str) -> Result<Protocol, v2::Error> {
    let path = uri.path();
    let query = uri.query().unwrap_or_default();
    let result = v2::parse_v2_request(path, query, email);
    if result != Err(v2::Error::OutOfScope) {
        return result;
    }

    // The wire parser compares local parts exactly. Retry only for a case
    // variant of the bound mailbox, preserving literal '+' in both forms.
    let raw = query
        .split('&')
        .filter_map(|field| field.split_once('='))
        .find(|(key, _)| key.eq_ignore_ascii_case("email"))
        .map(|(_, value)| value)
        .or_else(|| path.rsplit_once('/').map(|(_, value)| value))
        .ok_or(v2::Error::InvalidUrl)?;
    let address = decode_query_component(&raw.replace('+', "%2B")).ok_or(v2::Error::InvalidUrl)?;
    if !address.eq_ignore_ascii_case(email) {
        return result;
    }
    v2::parse_v2_request(path, query, &address)
}

fn discovery_json(uri: &hyper::Uri, settings: &Settings<'_>) -> Result<String, StatusCode> {
    settings
        .validate()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let protocol = json_protocol(uri, settings.email).map_err(|error| match error {
        v2::Error::OutOfScope => StatusCode::NOT_FOUND,
        _ => StatusCode::BAD_REQUEST,
    })?;
    let external = settings.external;
    let pox_url;
    let (name, url) = match protocol {
        Protocol::Ews => ("EWS", external.ews_url),
        Protocol::Oab => ("OAB", external.oab_url),
        Protocol::MapiHttp => ("MapiHttp", external.mapi_mail_store_url),
        Protocol::AutodiscoverV1 => {
            pox_url = format!("https://{}/autodiscover/autodiscover.xml", external.server);
            ("Autodiscoverv1", pox_url.as_str())
        }
        Protocol::ActiveSync => return Err(StatusCode::NOT_FOUND),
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
    match autodiscover::parse_pox_request(body) {
        Ok(pox) if pox.email.eq_ignore_ascii_case(settings.email) => {
            autodiscover::build_pox_response(settings)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
        }
        Ok(_) => {
            // Use the common error schema, without echoing either mailbox.
            let now = jiff::Timestamp::now().to_zoned(jiff::tz::TimeZone::UTC);
            Ok(format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
<Response><Error Time="{}" Id="0"><ErrorCode>500</ErrorCode><Message>The e-mail address cannot be found.</Message><DebugData/></Error></Response>
</Autodiscover>"#,
                now.strftime("%H:%M:%S")
            ))
        }
        Err(AutodiscoverError::InvalidXml) => {
            let xml = std::str::from_utf8(body).map_err(|_| StatusCode::BAD_REQUEST)?;
            let request = soap_request(xml).ok_or(StatusCode::BAD_REQUEST)?;
            soap_response(&request, settings)
        }
        Err(_) => Err(StatusCode::BAD_REQUEST),
    }
}

const SOAP: &[u8] = b"http://schemas.xmlsoap.org/soap/envelope/";
const ADDRESSING: &[u8] = b"http://www.w3.org/2005/08/addressing";
const DISCOVERY_NS: &str = "http://schemas.microsoft.com/exchange/2010/Autodiscover";
const DISCOVERY: &[u8] = DISCOVERY_NS.as_bytes();
const ACTION: &str =
    "http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/GetUserSettings";

fn xml_chars(text: &str) -> bool {
    text.chars().all(|c| {
        matches!(c, '\t' | '\r' | '\n') || (c >= ' ' && !matches!(c, '\u{fffe}' | '\u{ffff}'))
    })
}

struct SoapRequest {
    mailboxes: Vec<String>,
    requested: Vec<String>,
}

// Consume the complete SOAP 1.1 grammar before producing any per-user results.
fn soap_request(xml: &str) -> Option<SoapRequest> {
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
    let mut mailboxes = Vec::new();
    while soap.at(DISCOVERY, b"User") {
        soap.advance()?;
        if !soap.at(DISCOVERY, b"Mailbox") {
            return None;
        }
        let mailbox = soap.field()?;
        if !mailbox.contains('@') {
            return None;
        }
        mailboxes.push(mailbox);
        soap.close()?; // User
    }
    soap.close()?; // Users
    soap.open(DISCOVERY, b"RequestedSettings")?;
    let mut requested = Vec::new();
    while soap.at(DISCOVERY, b"Setting") {
        requested.push(soap.field()?);
    }
    soap.close()?; // RequestedSettings
    soap.close()?; // Request
    soap.close()?; // GetUserSettingsRequestMessage
    soap.close()?; // Body
    soap.close()?; // Envelope
    if !matches!(soap.event, Event::Eof) || mailboxes.is_empty() || requested.is_empty() {
        return None;
    }
    Some(SoapRequest {
        mailboxes,
        requested,
    })
}

// The wire builder only supports one user requesting every setting. Keep that
// response shape for each authorized user, including the shared XML size limit.
fn soap_response(request: &SoapRequest, settings: &Settings<'_>) -> Result<String, StatusCode> {
    settings
        .validate()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:i="http://www.w3.org/2001/XMLSchema-instance" xmlns="{DISCOVERY_NS}">
<s:Header><a:Action s:mustUnderstand="1">{ACTION}Response</a:Action></s:Header>
<s:Body><GetUserSettingsResponseMessage><Response>
<ErrorCode>NoError</ErrorCode><ErrorMessage/>
<UserResponses>"#
    );
    for mailbox in &request.mailboxes {
        if mailbox.eq_ignore_ascii_case(settings.email) {
            xml.push_str("<UserResponse><ErrorCode>NoError</ErrorCode><ErrorMessage/>\n");
            append_user_settings(&mut xml, &request.requested, settings)?;
            xml.push_str("</UserResponse>");
        } else {
            xml.push_str(
                "<UserResponse><ErrorCode>InvalidUser</ErrorCode>\
                 <ErrorMessage>The e-mail address cannot be found.</ErrorMessage>\
                 <UserSettingErrors/><UserSettings/></UserResponse>",
            );
        }
        if xml.len() > MAX_BODY_BYTES {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
    xml.push_str(
        "</UserResponses></Response></GetUserSettingsResponseMessage></s:Body></s:Envelope>",
    );
    if xml.len() > MAX_BODY_BYTES {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    Ok(xml)
}

fn append_user_settings(
    xml: &mut String,
    requested: &[String],
    settings: &Settings<'_>,
) -> Result<(), StatusCode> {
    let mut errors = String::new();
    let mut values = String::new();
    for name in requested {
        let value = match name.as_str() {
            "UserDisplayName" => Some(settings.display_name),
            "AutoDiscoverSMTPAddress" => Some(settings.email),
            "InternalRpcClientServer" => Some(settings.internal.server),
            "ExternalMailboxServer" => Some(settings.external.server),
            "InternalEwsUrl" => Some(settings.internal.ews_url),
            "ExternalEwsUrl" => Some(settings.external.ews_url),
            "InternalOABUrl" => Some(settings.internal.oab_url),
            "ExternalOABUrl" => Some(settings.external.oab_url),
            _ => None,
        };
        if let Some(value) = value {
            values.push_str(&format!(
                r#"<UserSetting i:type="StringSetting"><Name>{name}</Name><Value>{}</Value></UserSetting>"#,
                xml_escape(value)
            ));
        } else {
            errors.push_str(&format!(
                "<UserSettingError><ErrorCode>InvalidSetting</ErrorCode>\
                 <ErrorMessage>Unsupported setting.</ErrorMessage>\
                 <SettingName>{}</SettingName></UserSettingError>",
                xml_escape(name)
            ));
        }
        if xml.len() + errors.len() + values.len() > MAX_BODY_BYTES {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
    if errors.is_empty() {
        xml.push_str("<UserSettingErrors/>");
    } else {
        xml.push_str("<UserSettingErrors>");
        xml.push_str(&errors);
        xml.push_str("</UserSettingErrors>");
    }
    xml.push_str("<UserSettings>");
    xml.push_str(&values);
    xml.push_str("</UserSettings>");
    Ok(())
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
    async fn json_pox_transition_uses_only_the_bound_external_server() {
        let mut s = settings();
        s.email = "alex+desk@example.org";
        s.internal.server = "office.example.org";
        for uri in [
            "/autodiscover/autodiscover.json/v1.0/Alex%2BDesk%40EXAMPLE.ORG?Protocol=Autodiscoverv1",
            "/autodiscover/autodiscover.json?Email=%41lex+Desk%40example.org&Protocol=AutodiscoverV1",
        ] {
            let request = Request::get(uri)
                .header("host", "other.example.net")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let reply = authorized(request, &s).await;
            assert_eq!(reply.status(), StatusCode::OK);
            assert_eq!(reply.headers()[CONTENT_TYPE], "application/json");
            assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
            let body = reply.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                serde_json::json!({
                    "Protocol": "Autodiscoverv1",
                    "Url": "https://mail.example.org/autodiscover/autodiscover.xml"
                })
            );
        }
        let path =
            "/autodiscover/autodiscover.json/v1.0/Alex%40example.org?Protocol=Autodiscoverv1";
        assert_eq!(
            discovery_json(&path.parse().unwrap(), &s),
            Err(StatusCode::NOT_FOUND)
        );
        s.email = "alex@example.org";
        assert_eq!(
            discovery_json(
                &format!("{path}&Email=alex@example.org").parse().unwrap(),
                &s
            ),
            Err(StatusCode::BAD_REQUEST)
        );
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
    async fn case_variants_match_the_full_wire_responses() {
        let s = settings();
        for (xml, mime, expected) in [
            (
                POX.replace("Sam", "sam"),
                "Application/XML; charset=\"UTF-8\"",
                autodiscover::build_pox_response(&s),
            ),
            (
                soap().replace("Sam&amp;Co@example.org", "SAM&amp;co@EXAMPLE.ORG"),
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
    async fn unavailable_recipients_get_protocol_errors_without_mailbox_data() {
        for (xml, code) in [(POX.to_owned(), "500"), (soap(), "InvalidUser")] {
            for email in ["missing@example.org", "other@example.net"] {
                let request = xml
                    .replace("EXAMPLE.ORG", "example.org")
                    .replace("Sam&amp;Co@example.org", email);
                let reply = authorized(post(request), &settings()).await;
                assert_eq!(reply.status(), StatusCode::OK);
                assert_eq!(reply.headers()[CONTENT_TYPE], "text/xml; charset=utf-8");
                assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
                let bytes = reply.into_body().collect().await.unwrap().to_bytes();
                let body = std::str::from_utf8(&bytes).unwrap();
                assert!(body.contains(&format!("<ErrorCode>{code}</ErrorCode>")));
                assert!(!body.contains(['@', '&']));
                assert!(!body.contains("mail.example.org"));
                assert!(!body.contains("<Value>"));
            }
        }
    }

    fn with_settings(names: &str) -> String {
        let mut xml = soap();
        let start = xml.find("<RequestedSettings>").unwrap() + "<RequestedSettings>".len();
        let end = xml.find("</RequestedSettings>").unwrap();
        xml.replace_range(start..end, names);
        xml
    }

    #[test]
    fn soap_reports_only_requested_settings_and_escapes_unsupported_names() {
        let valid = "<Setting>ExternalEwsUrl</Setting>";
        let invalid = "<Setting>Bad&lt;Name&amp;</Setting>";
        for (names, supported, unsupported) in [
            (valid.to_owned(), true, false),
            (invalid.to_owned(), false, true),
            (format!("{invalid}{valid}"), true, true),
        ] {
            let xml = dispatch(with_settings(&names).as_bytes(), &settings()).unwrap();
            assert_eq!(xml.matches("<UserSetting ").count(), usize::from(supported));
            assert_eq!(
                xml.contains("<Name>ExternalEwsUrl</Name><Value>https://mail.example.org/EWS/Exchange.asmx</Value>"),
                supported
            );
            assert_eq!(
                xml.contains("<ErrorCode>InvalidSetting</ErrorCode>"),
                unsupported
            );
            assert_eq!(
                xml.contains("<SettingName>Bad&lt;Name&amp;</SettingName>"),
                unsupported
            );
            assert!(!xml.contains("Sam"));
        }
    }

    #[test]
    fn soap_authorizes_each_user_in_order_and_bounds_the_complete_reply() {
        let other = "<User><Mailbox>other@example.org</Mailbox></User>";
        let request = with_settings("<Setting>UserDisplayName</Setting>")
            .replace("<Users>", &format!("<Users>{other}"))
            .replace("</Users>", &format!("{other}</Users>"));
        let xml = dispatch(request.as_bytes(), &settings()).unwrap();
        let users: Vec<_> = xml.split("<UserResponse>").skip(1).collect();
        assert_eq!(users.len(), 3);
        assert!(users[0].starts_with("<ErrorCode>InvalidUser</ErrorCode>"));
        assert!(users[1].starts_with("<ErrorCode>NoError</ErrorCode>"));
        assert!(users[1].contains("<Value>Sam &amp; Co</Value>"));
        assert!(users[2].starts_with("<ErrorCode>InvalidUser</ErrorCode>"));
        assert_eq!(xml.matches("<Value>").count(), 1);
        assert!(!xml.contains("other@example.org"));

        let oversized = soap().replace("</Users>", &format!("{}</Users>", other.repeat(120)));
        assert!(oversized.len() < MAX_BODY_BYTES);
        assert_eq!(
            dispatch(oversized.as_bytes(), &settings()),
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        );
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
            soap.replace("</User>", "<Mailbox>other@example.org</Mailbox></User>"),
            soap.replace("</Users>", "<User></User></Users>"),
            soap.replace("<User><Mailbox>Sam&amp;Co@example.org</Mailbox></User>", ""),
            with_settings(""),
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
    async fn never_returns_settings_for_invalid_endpoints() {
        for xml in [POX.to_owned(), soap()] {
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
