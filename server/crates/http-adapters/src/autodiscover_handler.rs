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
use setjoin_authz::{auth_authority::AuthFuture, principals::MailboxPrincipal};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_http_wire::autodiscover::{
    self, same_mailbox, AutodiscoverError, PublishedProtocols, Settings, MAX_BODY_BYTES,
};
use setjoin_http_wire::autodiscover_conformance::{self as v2, Protocol};
use setjoin_http_wire::input::read_body;
use setjoin_http_wire::xml_escape;
use std::sync::Arc;

/// One fresh, scoped read of the requested aliases. Return stored addresses
/// for this principal's mailbox only, or None if the read did not complete.
pub trait AliasDirectory: Send + Sync {
    fn lookup<'a>(&'a self, targets: &'a [String]) -> AuthFuture<'a, Option<Vec<String>>>;
}

/// Trusted request extension supplied by the host after authenticating the
/// mailbox. Hosts without this extension support only the primary mailbox
/// and publish the settings permitted by the mounted routes.
#[derive(Clone)]
pub struct DiscoveryPolicy {
    pub authority: AuthorityKey,
    pub published: PublishedProtocols,
    pub aliases: Arc<dyn AliasDirectory>,
}

impl DiscoveryPolicy {
    fn matches(&self, principal: &MailboxPrincipal) -> bool {
        principal.generation().0 != 0
            && principal.require_read().is_ok()
            && self
                .authority
                .check_current(AuthorityKey {
                    actor: principal.actor(),
                    scope: ResourceScope::Mailbox(principal.mailbox()),
                    generation: principal.generation(),
                })
                .is_ok()
    }
}

// The gateway binds these limits before a backend can install its mailbox
// policy. Keep them separate so neither the alias directory nor either
// restriction can be replaced by the other.
#[derive(Clone, Copy)]
struct DiscoveryRoutes(PublishedProtocols);

fn publication<B>(request: &Request<B>, backend: Option<PublishedProtocols>) -> PublishedProtocols {
    match (request.extensions().get::<DiscoveryRoutes>(), backend) {
        (Some(DiscoveryRoutes(routes)), Some(allowed)) => PublishedProtocols {
            ews: routes.ews && allowed.ews,
            oab: routes.oab && allowed.oab,
            mapi_http: routes.mapi_http && allowed.mapi_http,
        },
        (Some(routes), None) => routes.0,
        (None, Some(allowed)) => allowed,
        // Only standalone handlers without either restriction publish all settings.
        (None, None) => PublishedProtocols::ALL,
    }
}

pub(crate) fn restrict_discovery<B>(request: &mut Request<B>, routes: PublishedProtocols) {
    let routes = publication(request, Some(routes));
    request.extensions_mut().insert(DiscoveryRoutes(routes));
}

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
        let principal = principal.filter(|p| {
            request
                .extensions()
                .get::<DiscoveryPolicy>()
                .is_none_or(|policy| policy.matches(p))
        });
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
        let policy = request.extensions_mut().remove::<DiscoveryPolicy>();
        let published = publication(&request, policy.as_ref().map(|policy| policy.published));
        let method = if json { Method::GET } else { Method::POST };
        let parsed = if request.method() != method {
            Err(StatusCode::METHOD_NOT_ALLOWED)
        } else if settings.validate().is_err() {
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        } else if json {
            let uri = request.uri();
            v2::parse_v2_target(uri.path(), uri.query().unwrap_or_default())
                .map(|(email, protocol)| DiscoveryRequest::Json(email, protocol))
                .map_err(|_| StatusCode::BAD_REQUEST)
        } else if !xml_content_type(request.headers()) {
            Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)
        } else {
            match read_body(&mut request, MAX_BODY_BYTES).await {
                Ok(body) => parse_xml(&body),
                Err(413) => Err(StatusCode::PAYLOAD_TOO_LARGE),
                Err(_) => Err(StatusCode::BAD_REQUEST),
            }
        };
        let result = match parsed {
            Ok(parsed) => parsed.reply(settings, published, policy.as_ref()).await,
            Err(status) => Err(status),
        };
        response(result, json)
    }
}

enum DiscoveryRequest {
    Json(String, Protocol),
    Pox(String),
    Soap(SoapRequest),
}

impl DiscoveryRequest {
    async fn reply(
        &self,
        settings: &Settings<'_>,
        published: PublishedProtocols,
        policy: Option<&DiscoveryPolicy>,
    ) -> Result<String, StatusCode> {
        let targets = match self {
            Self::Json(email, protocol) => {
                let enabled = match protocol {
                    Protocol::Ews => published.ews,
                    Protocol::Oab => published.oab,
                    Protocol::MapiHttp => published.mapi_http,
                    Protocol::ActiveSync => false,
                    Protocol::AutodiscoverV1 => true,
                };
                if !enabled {
                    return Err(StatusCode::NOT_FOUND);
                }
                std::slice::from_ref(email)
            }
            Self::Pox(email) => std::slice::from_ref(email),
            Self::Soap(request) => request.mailboxes.as_slice(),
        };
        // Keep every original position, including repeated users, while
        // batching directory reads independently of the number of users.
        let mut aliases = Vec::new();
        if let Some(policy) = policy {
            for target in targets {
                if !same_mailbox(settings.email, target) && !contains_mailbox(&aliases, target) {
                    aliases.push(target.clone());
                }
            }
            if !aliases.is_empty() {
                let stored = policy
                    .aliases
                    .lookup(&aliases)
                    .await
                    .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                aliases.retain(|target| matches_one(&stored, target));
            }
        }
        let authorized = |target: &str| {
            same_mailbox(settings.email, target) || contains_mailbox(&aliases, target)
        };
        let reply = match self {
            Self::Json(email, protocol) if authorized(email) => {
                discovery_json(*protocol, settings)?
            }
            Self::Json(..) => return Err(StatusCode::NOT_FOUND),
            Self::Pox(email) if authorized(email) => {
                autodiscover::build_pox_response_for(settings, published)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            }
            Self::Pox(_) => unknown_pox_user(),
            Self::Soap(request) => soap_response(request, settings, published, authorized)?,
        };
        if let Some(policy) = policy.filter(|_| !aliases.is_empty()) {
            let current = policy
                .aliases
                .lookup(&aliases)
                .await
                .ok_or(StatusCode::FORBIDDEN)?;
            if !aliases.iter().all(|target| matches_one(&current, target)) {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        Ok(reply)
    }
}

fn contains_mailbox(addresses: &[String], target: &str) -> bool {
    addresses.iter().any(|stored| same_mailbox(stored, target))
}

// Ambiguous directory results cannot establish ownership.
fn matches_one(addresses: &[String], target: &str) -> bool {
    let mut matches = addresses
        .iter()
        .filter(|stored| same_mailbox(stored, target));
    matches.next().is_some() && matches.next().is_none()
}

fn discovery_json(protocol: Protocol, settings: &Settings<'_>) -> Result<String, StatusCode> {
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

fn parse_xml(body: &[u8]) -> Result<DiscoveryRequest, StatusCode> {
    // A SOAP envelope is outside the POX grammar. Never retry forbidden
    // markup, an unsupported POX schema or an invalid POX mailbox.
    match autodiscover::parse_pox_request(body) {
        Ok(pox) => Ok(DiscoveryRequest::Pox(pox.email)),
        Err(AutodiscoverError::InvalidXml) => {
            let xml = std::str::from_utf8(body).map_err(|_| StatusCode::BAD_REQUEST)?;
            soap_request(xml)
                .map(DiscoveryRequest::Soap)
                .ok_or(StatusCode::BAD_REQUEST)
        }
        Err(_) => Err(StatusCode::BAD_REQUEST),
    }
}

fn unknown_pox_user() -> String {
    // Use the common error schema, without echoing either mailbox.
    let now = jiff::Timestamp::now().to_zoned(jiff::tz::TimeZone::UTC);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
<Response><Error Time="{}" Id="0"><ErrorCode>500</ErrorCode><Message>The e-mail address cannot be found.</Message><DebugData/></Error></Response>
</Autodiscover>"#,
        now.strftime("%H:%M:%S")
    )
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
        autodiscover::validate_email(&mailbox).ok()?;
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
fn soap_response(
    request: &SoapRequest,
    settings: &Settings<'_>,
    published: PublishedProtocols,
    authorized: impl Fn(&str) -> bool,
) -> Result<String, StatusCode> {
    let mut xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:i="http://www.w3.org/2001/XMLSchema-instance" xmlns="{DISCOVERY_NS}">
<s:Header><a:Action s:mustUnderstand="1">{ACTION}Response</a:Action></s:Header>
<s:Body><GetUserSettingsResponseMessage><Response>
<ErrorCode>NoError</ErrorCode><ErrorMessage/>
<UserResponses>"#
    );
    for mailbox in &request.mailboxes {
        if authorized(mailbox) {
            xml.push_str("<UserResponse><ErrorCode>NoError</ErrorCode><ErrorMessage/>\n");
            append_user_settings(&mut xml, &request.requested, settings, published)?;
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
    published: PublishedProtocols,
) -> Result<(), StatusCode> {
    let mut errors = String::new();
    let mut values = String::new();
    for name in requested {
        let value = match name.as_str() {
            "UserDisplayName" => Some(settings.display_name),
            "AutoDiscoverSMTPAddress" => Some(settings.email),
            "InternalRpcClientServer" => Some(settings.internal.server),
            "ExternalMailboxServer" => Some(settings.external.server),
            "InternalEwsUrl" if published.ews => Some(settings.internal.ews_url),
            "ExternalEwsUrl" if published.ews => Some(settings.external.ews_url),
            "InternalOABUrl" if published.oab => Some(settings.internal.oab_url),
            "ExternalOABUrl" if published.oab => Some(settings.external.oab_url),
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
    use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
    use std::sync::Mutex;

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

    fn get(uri: &str) -> Request<Full<Bytes>> {
        Request::get(uri).body(Full::new(Bytes::new())).unwrap()
    }

    async fn success(response: Response<Body>) -> String {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    struct Directory<const N: usize> {
        reads: Mutex<Vec<Vec<String>>>,
        snapshots: [Option<Vec<String>>; N],
    }

    impl<const N: usize> AliasDirectory for Directory<N> {
        fn lookup<'a>(&'a self, targets: &'a [String]) -> AuthFuture<'a, Option<Vec<String>>> {
            let mut reads = self.reads.lock().unwrap();
            let result = self.snapshots[reads.len()].clone();
            reads.push(targets.to_vec());
            Box::pin(std::future::ready(result))
        }
    }

    fn policy<const N: usize>(aliases: Arc<Directory<N>>, ews: bool) -> DiscoveryPolicy {
        DiscoveryPolicy {
            authority: AuthorityKey {
                actor: ActorId::new(5).unwrap(),
                scope: ResourceScope::Mailbox(MailboxId::new(9).unwrap()),
                generation: Generation(2),
            },
            published: PublishedProtocols {
                ews,
                ..PublishedProtocols::default()
            },
            aliases,
        }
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
        s.email = "Alex+Desk@example.org";
        s.internal.server = "office.example.org";
        for uri in [
            "/autodiscover/autodiscover.json/v1.0/Alex%2BDesk%40EXAMPLE.ORG?Protocol=Autodiscoverv1",
            "/autodiscover/autodiscover.json?Email=%41lex+Desk%40example.org&Protocol=AutodiscoverV1",
            "/autodiscover/autodiscover.json/v1.0/Alex+Desk@example.org?Protocol=Autodiscoverv1",
            "/autodiscover/autodiscover.json?Email=Alex%2bDesk%40EXAMPLE.ORG&Protocol=AutodiscoverV1",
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
        refused(authorized(get(path), &s).await, StatusCode::NOT_FOUND).await;
        s.email = "alex@example.org";
        refused(authorized(get(path), &s).await, StatusCode::NOT_FOUND).await;
        refused(
            authorized(get(&format!("{path}&Email=alex@example.org")), &s).await,
            StatusCode::BAD_REQUEST,
        )
        .await;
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
    async fn unavailable_or_invalid_json_never_looks_up_an_alias() {
        let directory = Arc::new(Directory {
            reads: Mutex::default(),
            snapshots: [None, None],
        });
        let long = format!("{}@example.org", "x".repeat(v2::MAX_URL_BYTES));
        for (query, status) in [
            ("Email=a@example.org&Protocol=EWS", StatusCode::NOT_FOUND),
            ("Email=a@example.org&Protocol=OAB", StatusCode::NOT_FOUND),
            (
                "Email=a@example.org&Protocol=MapiHttp",
                StatusCode::NOT_FOUND,
            ),
            (
                "Email=a@example.org&Protocol=ActiveSync",
                StatusCode::NOT_FOUND,
            ),
            (
                "Email=a@example.org&Email=b@example.org&Protocol=EWS",
                StatusCode::BAD_REQUEST,
            ),
            (
                "Email=a@example.org&Protocol=EWS&Protocol=EWS",
                StatusCode::BAD_REQUEST,
            ),
            (
                "Email=a%GG@example.org&Protocol=EWS",
                StatusCode::BAD_REQUEST,
            ),
            (
                &format!("Email={long}&Protocol=EWS"),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let mut request = get(&format!("/autodiscover/autodiscover.json?{query}"));
            request
                .extensions_mut()
                .insert(policy(directory.clone(), false));
            refused(authorized(request, &settings()).await, status).await;
        }
        // Without a '?' the protocol suffix is part of the mailbox path.
        let mut request =
            get("/autodiscover/autodiscover.json/v1.0/sales%2Buk%40EXAMPLE.ORG&Protocol=EWS");
        request
            .extensions_mut()
            .insert(policy(directory.clone(), true));
        refused(
            authorized(request, &settings()).await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert!(directory.reads.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn late_mailbox_policy_preserves_mount_limits_and_alias_rechecks() {
        let alias = vec!["sales+uk@example.org".to_owned()];
        for (protocol, status, reads) in [
            ("EWS", StatusCode::NOT_FOUND, 0),
            ("MapiHttp", StatusCode::NOT_FOUND, 0),
            ("OAB", StatusCode::FORBIDDEN, 2),
        ] {
            let directory = Arc::new(Directory {
                reads: Mutex::default(),
                snapshots: [Some(alias.clone()), Some(Vec::new())],
            });
            let mut request = get(&format!(
                "/autodiscover/autodiscover.json?Email=sales+uk%40example.org&Protocol={protocol}"
            ));
            restrict_discovery(
                &mut request,
                PublishedProtocols {
                    ews: false,
                    ..PublishedProtocols::ALL
                },
            );
            restrict_discovery(&mut request, PublishedProtocols::ALL);
            // A mailbox backend supplies the authorized directory after
            // gateway admission and declines to publish MAPI.
            let mut mailbox = policy(directory.clone(), true);
            mailbox.published.oab = true;
            request.extensions_mut().insert(mailbox);
            refused(authorized(request, &settings()).await, status).await;
            assert_eq!(directory.reads.lock().unwrap().len(), reads);
        }
    }

    #[tokio::test]
    async fn json_aliases_preserve_plus_and_recheck_the_exact_local_part() {
        for prefix in [
            "/autodiscover/autodiscover.json?Email=sales+uk%40EXAMPLE.ORG&Protocol=",
            "/autodiscover/autodiscover.json?Email=sales%2Buk%40EXAMPLE.ORG&Protocol=",
            "/autodiscover/autodiscover.json/v1.0/sales+uk%40EXAMPLE.ORG?Protocol=",
            "/autodiscover/autodiscover.json/v1.0/sales%2Buk%40EXAMPLE.ORG?Protocol=",
        ] {
            for (protocol, ews, expected) in [
                ("EWS", true, "https://mail.example.org/EWS/Exchange.asmx"),
                (
                    "Autodiscoverv1",
                    false,
                    "https://mail.example.org/autodiscover/autodiscover.xml",
                ),
            ] {
                let stored = vec!["sales+uk@example.org".to_string()];
                let directory = Arc::new(Directory {
                    reads: Mutex::default(),
                    snapshots: [Some(stored.clone()), Some(stored)],
                });
                let mut request = get(&format!("{prefix}{protocol}"));
                request
                    .extensions_mut()
                    .insert(policy(directory.clone(), ews));
                let body = success(authorized(request, &settings()).await).await;
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&body).unwrap(),
                    serde_json::json!({"Protocol":protocol,"Url":expected})
                );
                assert_eq!(
                    *directory.reads.lock().unwrap(),
                    vec![vec!["sales+uk@EXAMPLE.ORG"]; 2]
                );
            }
        }
    }

    // #1558 distinguishes a failed lookup from a complete directory result.
    // Retry the same request as the configured alias becomes available.
    #[tokio::test]
    async fn alias_retries_distinguish_incomplete_missing_ambiguous_and_ready() {
        let mut settings = settings();
        settings.external.ews_url = "https://mail.example.org/EWS/Exchange.asmx?a=1&b=2";
        let pox = POX.replace("Sam&amp;Co", "R&amp;D&#43;uk");
        let soap = autodiscover::build_get_user_settings_request(
            "R&D+uk@EXAMPLE.ORG",
            "https://mail.example.org/autodiscover/autodiscover.svc",
        )
        .unwrap();
        for (mut request, xml_error) in [
            (
                get("/autodiscover/autodiscover.json?Email=R%26D%2Buk%40EXAMPLE.ORG&Protocol=EWS"),
                None,
            ),
            (post(pox), Some("500")),
            (post(soap), Some("InvalidUser")),
        ] {
            let alias = "R&D+uk@example.org".to_owned();
            let directory = Arc::new(Directory {
                reads: Mutex::default(),
                snapshots: [
                    None,
                    Some(Vec::new()),
                    Some(vec![alias.clone(), alias.clone()]),
                    Some(vec![alias.clone()]),
                    Some(vec![alias]),
                ],
            });
            request
                .extensions_mut()
                .insert(policy(directory.clone(), true));
            refused(
                authorized(request.clone(), &settings).await,
                StatusCode::SERVICE_UNAVAILABLE,
            )
            .await;
            for reads in 2..=3 {
                let reply = authorized(request.clone(), &settings).await;
                if let Some(code) = xml_error {
                    let xml = success(reply).await;
                    assert!(xml.contains(&format!("<ErrorCode>{code}</ErrorCode>")));
                    assert!(!xml.contains('@') && !xml.contains("https://"));
                } else {
                    refused(reply, StatusCode::NOT_FOUND).await;
                }
                assert_eq!(directory.reads.lock().unwrap().len(), reads);
            }

            let body = success(authorized(request, &settings).await).await;
            if xml_error.is_some() {
                assert!(body.contains("Sam&amp;Co@example.org"));
                assert!(body.contains("https://mail.example.org/EWS/Exchange.asmx?a=1&amp;b=2"));
                assert!(!body.contains("/OAB/") && !body.contains("/mapi/"));
            } else {
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&body).unwrap(),
                    serde_json::json!({"Protocol": "EWS", "Url": settings.external.ews_url})
                );
            }
            assert_eq!(
                *directory.reads.lock().unwrap(),
                vec![vec!["R&D+uk@EXAMPLE.ORG"]; 5]
            );
        }
    }

    #[tokio::test]
    async fn json_and_pox_withhold_alias_results_after_case_change_or_ambiguity() {
        let alias = "sales+uk@example.org".to_string();
        for current in [
            vec!["Sales+uk@example.org".to_string()],
            vec![alias.clone(), alias.clone()],
        ] {
            for mut request in [
                get("/autodiscover/autodiscover.json?Email=sales+uk%40example.org&Protocol=EWS"),
                post(POX.replace("Sam&amp;Co", "sales&#43;uk")),
            ] {
                let directory = Arc::new(Directory {
                    reads: Mutex::default(),
                    snapshots: [Some(vec![alias.clone()]), Some(current.clone())],
                });
                request
                    .extensions_mut()
                    .insert(policy(directory.clone(), true));
                refused(
                    authorized(request, &settings()).await,
                    StatusCode::FORBIDDEN,
                )
                .await;
                assert_eq!(directory.reads.lock().unwrap().len(), 2);
            }
        }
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
    async fn domain_case_variants_match_the_full_wire_responses() {
        let s = settings();
        for (xml, mime, expected) in [
            (
                POX.to_owned(),
                "Application/XML; charset=\"UTF-8\"",
                autodiscover::build_pox_response(&s),
            ),
            (
                soap().replace("Sam&amp;Co@example.org", "Sam&amp;Co@EXAMPLE.ORG"),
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
            for email in [
                "missing@example.org",
                "other@example.net",
                "sam&amp;Co@example.org",
                "SAM&amp;co@EXAMPLE.ORG",
            ] {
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

    #[tokio::test]
    async fn soap_reports_only_requested_settings_and_escapes_unsupported_names() {
        let valid = "<Setting>ExternalEwsUrl</Setting>";
        let invalid = "<Setting>Bad&lt;Name&amp;</Setting>";
        for (names, supported, unsupported) in [
            (valid.to_owned(), true, false),
            (invalid.to_owned(), false, true),
            (format!("{invalid}{valid}"), true, true),
        ] {
            let xml = success(authorized(post(with_settings(&names)), &settings()).await).await;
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

    #[tokio::test]
    async fn soap_authorizes_each_user_in_order_and_bounds_the_complete_reply() {
        let other = "<User><Mailbox>other@example.org</Mailbox></User>";
        let request = with_settings("<Setting>UserDisplayName</Setting>")
            .replace("<Users>", &format!("<Users>{other}"))
            .replace("</Users>", &format!("{other}</Users>"));
        let xml = success(authorized(post(request), &settings()).await).await;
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
        refused(
            authorized(post(oversized), &settings()).await,
            StatusCode::INTERNAL_SERVER_ERROR,
        )
        .await;
    }

    #[tokio::test]
    async fn soap_rechecks_all_accepted_aliases_and_withholds_a_revoked_batch() {
        let users = concat!(
            "<User><Mailbox>sales&#43;uk@EXAMPLE.ORG</Mailbox></User>",
            "<User><Mailbox>Sales+uk@example.org</Mailbox></User>",
            "<User><Mailbox>other@example.org</Mailbox></User>",
            "<User><Mailbox>sales+uk@example.org</Mailbox></User>",
            "<User><Mailbox>team@example.org</Mailbox></User>",
        );
        let batch = soap().replace("</Users>", &format!("{users}</Users>"));
        let mut settings = settings();
        settings.display_name = "Alice <OABUrl>";
        let stored = vec![
            "sales+uk@example.org".to_string(),
            "team@example.org".to_string(),
        ];
        for (initial, current, status) in [
            (None, None, StatusCode::SERVICE_UNAVAILABLE),
            (Some(stored.clone()), None, StatusCode::FORBIDDEN),
            (
                Some(stored.clone()),
                Some(vec![stored[0].clone()]),
                StatusCode::FORBIDDEN,
            ),
            (
                Some(stored.clone()),
                Some(vec![stored[1].clone()]),
                StatusCode::FORBIDDEN,
            ),
            (Some(stored.clone()), Some(stored.clone()), StatusCode::OK),
        ] {
            let directory = Arc::new(Directory {
                reads: Mutex::default(),
                snapshots: [initial, current],
            });
            let mut request = post(batch.clone());
            request
                .extensions_mut()
                .insert(policy(directory.clone(), false));
            let reply = authorized(request, &settings).await;
            if status == StatusCode::OK {
                let body = success(reply).await;
                let users: Vec<_> = body.split("<UserResponse>").skip(1).collect();
                assert_eq!(users.len(), 6);
                for (user, allowed) in users.iter().zip([true, true, false, false, true, true]) {
                    assert_eq!(user.starts_with("<ErrorCode>NoError</ErrorCode>"), allowed);
                    assert_eq!(
                        user.starts_with("<ErrorCode>InvalidUser</ErrorCode>"),
                        !allowed
                    );
                    assert_eq!(
                        user.contains("<Value>Sam&amp;Co@example.org</Value>"),
                        allowed
                    );
                    assert_eq!(
                        user.contains("<Value>Alice &lt;OABUrl&gt;</Value>"),
                        allowed
                    );
                    assert_eq!(
                        user.matches("<ErrorCode>InvalidSetting</ErrorCode>")
                            .count(),
                        if allowed { 4 } else { 0 }
                    );
                    for name in [
                        "InternalEwsUrl",
                        "ExternalEwsUrl",
                        "InternalOABUrl",
                        "ExternalOABUrl",
                    ] {
                        assert_eq!(
                            user.matches(&format!("<SettingName>{name}</SettingName>"))
                                .count(),
                            usize::from(allowed)
                        );
                    }
                }
                assert!(!body.contains("https://"));
                assert!(
                    !body.contains("sales+uk")
                        && !body.contains("team@")
                        && !body.contains("other@")
                );
            } else {
                refused(reply, status).await;
            }
            let reads = directory.reads.lock().unwrap();
            assert_eq!(
                reads[0],
                [
                    "sales+uk@EXAMPLE.ORG",
                    "Sales+uk@example.org",
                    "other@example.org",
                    "team@example.org"
                ]
            );
            if status == StatusCode::SERVICE_UNAVAILABLE {
                assert_eq!(reads.len(), 1);
            } else {
                assert_eq!(reads[1], ["sales+uk@EXAMPLE.ORG", "team@example.org"]);
            }
        }
    }

    #[tokio::test]
    async fn malformed_or_oversized_soap_never_resolves_partial_aliases() {
        let directory = Arc::new(Directory {
            reads: Mutex::default(),
            snapshots: [None, None],
        });
        let alias = soap().replace("Sam&amp;Co@", "team@");
        let oversized = format!("{alias}{}", " ".repeat(MAX_BODY_BYTES));
        for (xml, status) in [
            (
                alias.replace(
                    "</Users>",
                    "<User><Mailbox>x@@example.org</Mailbox></User></Users>",
                ),
                StatusCode::BAD_REQUEST,
            ),
            (
                alias.replace(
                    "</Users>",
                    "<User><Mailbox>bad@localhost</Mailbox></User></Users>",
                ),
                StatusCode::BAD_REQUEST,
            ),
            (alias.replace("</s:Envelope>", ""), StatusCode::BAD_REQUEST),
            (oversized, StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            let mut request = post(xml);
            request
                .extensions_mut()
                .insert(policy(directory.clone(), true));
            refused(authorized(request, &settings()).await, status).await;
        }
        assert!(directory.reads.lock().unwrap().is_empty());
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
