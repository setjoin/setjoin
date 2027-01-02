//! Outlook Autodiscover POX and SOAP 1.1 wire documents. The caller must
//! authorize the mailbox and supply trusted service settings before replying.
//! Callers making connections must also check resolved addresses and redirects.
#![forbid(unsafe_code)]

use crate::{query::decode_query_component, xml_escape};

/// Apply this limit to the HTTP reader as well as the complete XML document.
pub const MAX_BODY_BYTES: usize = 16 * 1024;
const REQUEST_NS: &str =
    "http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006";
const RESPONSE_NS: &str =
    "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a";
const SOAP_NS: &str = "http://schemas.microsoft.com/exchange/2010/Autodiscover";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AutodiscoverError {
    TooLarge,
    ForbiddenMarkup,
    InvalidXml,
    UnsupportedSchema,
    InvalidEmail,
    InvalidEndpoint,
}

use AutodiscoverError::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoxRequest {
    pub email: String,
    pub acceptable_response_schema: String,
}

fn xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | ' '..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..)
}

fn space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

// Consume only the fixed POX grammar. There is no recursive descent into
// arbitrary subtrees, entity resolver, or search for fields inside other tags.
struct Xml<'a>(&'a str);

impl<'a> Xml<'a> {
    fn skip_space(&mut self) {
        self.0 = self.0.trim_start_matches(space);
    }

    fn take(&mut self, token: &str) -> Result<(), AutodiscoverError> {
        self.0 = self.0.strip_prefix(token).ok_or(InvalidXml)?;
        Ok(())
    }

    // Only the declaration and the root can carry attributes.
    fn attributes(&mut self, end: &str) -> Result<Vec<(&'a str, &'a str)>, AutodiscoverError> {
        let mut attrs = Vec::new();
        loop {
            let before = self.0;
            self.skip_space();
            if let Some(rest) = self.0.strip_prefix(end) {
                self.0 = rest;
                return Ok(attrs);
            }
            if before.len() == self.0.len() || attrs.len() == 3 {
                return Err(InvalidXml);
            }
            let (name, rest) = self.0.split_once('=').ok_or(InvalidXml)?;
            let name = name.trim_end_matches(space);
            if attrs.iter().any(|&(key, _)| key == name) {
                return Err(InvalidXml);
            }
            let mut chars = rest.trim_start_matches(space).chars();
            let quote = chars
                .next()
                .filter(|c| matches!(c, '"' | '\''))
                .ok_or(InvalidXml)?;
            let (value, rest) = chars.as_str().split_once(quote).ok_or(InvalidXml)?;
            attrs.push((name, value));
            self.0 = rest;
        }
    }

    fn root(&mut self) -> Result<&'a str, AutodiscoverError> {
        if let Some(rest) = self.0.strip_prefix("<?xml") {
            self.0 = rest;
            let attrs = self.attributes("?>")?;
            let [("version", "1.0"), tail @ ..] = attrs.as_slice() else {
                return Err(InvalidXml);
            };
            let tail = if let [("encoding", encoding), rest @ ..] = tail {
                if !encoding.eq_ignore_ascii_case("utf-8") {
                    return Err(InvalidXml);
                }
                rest
            } else {
                tail
            };
            if !matches!(tail, [] | [("standalone", "yes" | "no")]) {
                return Err(InvalidXml);
            }
        }
        self.skip_space();
        self.take("<")?;
        let end = self.0.find(|c| space(c) || c == '>').ok_or(InvalidXml)?;
        let (name, rest) = self.0.split_at(end);
        self.0 = rest;
        let prefix = name.strip_suffix("Autodiscover").ok_or(InvalidXml)?;
        let binding = if prefix.is_empty() {
            "xmlns".to_owned()
        } else {
            let id = prefix.strip_suffix(':').ok_or(InvalidXml)?;
            let mut bytes = id.bytes();
            if !bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                || !bytes.all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                || matches!(id, "xml" | "xmlns")
            {
                return Err(InvalidXml);
            }
            format!("xmlns:{id}")
        };
        let mut bound = false;
        for (key, value) in self.attributes(">")? {
            match (key, value) {
                (key, REQUEST_NS) if key == binding => bound = true,
                ("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance")
                | ("xmlns:xsd", "http://www.w3.org/2001/XMLSchema") => {}
                _ => return Err(InvalidXml),
            }
        }
        if !bound && !prefix.is_empty() {
            return Err(InvalidXml);
        }
        Ok(prefix)
    }

    fn tag(&mut self, prefix: &str, name: &str, closing: bool) -> Result<(), AutodiscoverError> {
        self.skip_space();
        self.take(if closing { "</" } else { "<" })?;
        self.take(prefix)?;
        self.take(name)?;
        self.skip_space();
        self.take(">")
    }

    fn field(&mut self, prefix: &str, name: &str) -> Result<String, AutodiscoverError> {
        self.tag(prefix, name, false)?;
        let end = self.0.find('<').ok_or(InvalidXml)?;
        let (text, rest) = self.0.split_at(end);
        self.0 = rest;
        self.tag(prefix, name, true)?;
        decode_text(text.trim_matches(space))
    }
}

// Expand only predefined XML escapes and character references, exactly once.
fn decode_text(mut text: &str) -> Result<String, AutodiscoverError> {
    let mut out = String::with_capacity(text.len());
    while let Some((plain, rest)) = text.split_once('&') {
        out.push_str(plain);
        let (reference, rest) = rest.split_once(';').ok_or(InvalidXml)?;
        out.push(match reference {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let number = reference.strip_prefix('#').ok_or(InvalidXml)?;
                let (digits, radix) = number.strip_prefix('x').map_or((number, 10), |s| (s, 16));
                if digits.starts_with('+') {
                    return Err(InvalidXml);
                }
                u32::from_str_radix(digits, radix)
                    .ok()
                    .and_then(char::from_u32)
                    .filter(|&c| xml_char(c))
                    .ok_or(InvalidXml)?
            }
        });
        text = rest;
    }
    out.push_str(text);
    Ok(out)
}

/// Parse a complete UTF-8 Outlook request with an optional XML declaration.
/// Accept bare tags or a single default/prefixed request namespace on the root.
/// Reject all markup declarations (including DTDs, comments and CDATA).
pub fn parse_pox_request(body: &[u8]) -> Result<PoxRequest, AutodiscoverError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(TooLarge);
    }
    let text = std::str::from_utf8(body).map_err(|_| InvalidXml)?;
    if !text.chars().all(xml_char) {
        return Err(InvalidXml);
    }
    if text.contains("<!") {
        return Err(ForbiddenMarkup);
    }
    let mut xml = Xml(text.strip_prefix('\u{feff}').unwrap_or(text));
    let prefix = xml.root()?;
    xml.tag(prefix, "Request", false)?;
    let email = xml.field(prefix, "EMailAddress")?;
    let acceptable_response_schema = xml.field(prefix, "AcceptableResponseSchema")?;
    xml.tag(prefix, "Request", true)?;
    xml.tag(prefix, "Autodiscover", true)?;
    xml.skip_space();
    if !xml.0.is_empty() {
        return Err(InvalidXml);
    }
    validate_email(&email)?;
    if acceptable_response_schema != RESPONSE_NS {
        return Err(UnsupportedSchema);
    }
    Ok(PoxRequest {
        email,
        acceptable_response_schema,
    })
}

pub(crate) fn dns_name(name: &str) -> bool {
    if name.len() > 253 {
        return false;
    }
    let Some((_, tld)) = name.rsplit_once('.') else {
        return false;
    };
    // URL parsers can interpret a numeric final label as IPv4, including hex.
    if !tld.bytes().any(|b| b.is_ascii_alphabetic())
        || tld
            .strip_prefix("0x")
            .or_else(|| tld.strip_prefix("0X"))
            .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
        || ["localhost", "localdomain", "internal", "local"]
            .iter()
            .any(|suffix| tld.eq_ignore_ascii_case(suffix))
    {
        return false;
    }
    name.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// SMTP dot-atom addresses with a DNS domain. Preserve local-part case.
pub fn validate_email(email: &str) -> Result<(), AutodiscoverError> {
    let (local, domain) = email.split_once('@').ok_or(InvalidEmail)?;
    if email.len() > 254
        || local.len() > 64
        || local.split('.').any(|atom| {
            atom.is_empty()
                || !atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~`{|}".contains(&b))
        })
        || !dns_name(domain)
    {
        return Err(InvalidEmail);
    }
    Ok(())
}

/// Compare parsed mailbox addresses. Only the DNS domain ignores ASCII case.
pub fn same_mailbox(email: &str, hint: &str) -> bool {
    email.split_once('@').zip(hint.split_once('@')).is_some_and(
        |((local, domain), (user, host))| {
            !local.is_empty()
                && !domain.is_empty()
                && !domain.contains('@')
                && local == user
                && domain.eq_ignore_ascii_case(host)
        },
    )
}

fn https_endpoint(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https")
        || !url
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?@!$&'()*+,;=%".contains(&b))
    {
        return false;
    }
    if url.contains('%')
        && decode_query_component(url).is_none_or(|text| text.bytes().any(|b| b.is_ascii_control()))
    {
        return false;
    }
    // Both networks require DNS names. A colon can only introduce a port.
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    match authority.split_once(':') {
        Some((host, port)) => {
            dns_name(host)
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|n| n != 0)
        }
        None => dns_name(authority),
    }
}

/// One network's bare Exchange FQDN and absolute HTTPS URLs with DNS hosts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Endpoints<'a> {
    pub server: &'a str,
    pub ews_url: &'a str,
    pub oab_url: &'a str,
    pub mapi_mail_store_url: &'a str,
    pub mapi_address_book_url: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Settings<'a> {
    pub email: &'a str,
    pub display_name: &'a str,
    pub internal: Endpoints<'a>,
    pub external: Endpoints<'a>,
}

impl Settings<'_> {
    /// Validate the mailbox and both networks before publishing discovery data.
    pub fn validate(&self) -> Result<(), AutodiscoverError> {
        if self.display_name.len() > MAX_BODY_BYTES {
            return Err(TooLarge);
        }
        if !self.display_name.chars().all(xml_char) {
            return Err(InvalidXml);
        }
        validate_email(self.email)?;
        for endpoint in [self.internal, self.external] {
            if !dns_name(endpoint.server) {
                return Err(InvalidEndpoint);
            }
            for url in [
                endpoint.ews_url,
                endpoint.oab_url,
                endpoint.mapi_mail_store_url,
                endpoint.mapi_address_book_url,
            ] {
                if url.len() > MAX_BODY_BYTES {
                    return Err(TooLarge);
                }
                if !https_endpoint(url) {
                    return Err(InvalidEndpoint);
                }
            }
        }
        Ok(())
    }
}

fn bounded(xml: String) -> Result<String, AutodiscoverError> {
    if xml.len() > MAX_BODY_BYTES {
        return Err(TooLarge);
    }
    Ok(xml)
}

/// Advertise EXCH and EXPR plus the MAPIHTTP v1 mail store and address book.
pub fn build_pox_response(settings: &Settings<'_>) -> Result<String, AutodiscoverError> {
    build_pox_response_for(settings, PublishedProtocols::ALL)
}

/// Services the host can actually deliver for the authenticated mailbox.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PublishedProtocols {
    pub ews: bool,
    pub oab: bool,
    pub mapi_http: bool,
}

impl PublishedProtocols {
    pub const ALL: Self = Self {
        ews: true,
        oab: true,
        mapi_http: true,
    };
}

/// Omit both legacy protocol blocks when neither service has a URL to publish.
pub fn build_pox_response_for(
    settings: &Settings<'_>,
    published: PublishedProtocols,
) -> Result<String, AutodiscoverError> {
    settings.validate()?;
    let internal = settings.internal;
    let external = settings.external;
    let mut xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
<Response xmlns="{RESPONSE_NS}">
<User><DisplayName>{}</DisplayName><AutoDiscoverSMTPAddress>{}</AutoDiscoverSMTPAddress></User>
<Account><AccountType>email</AccountType><Action>settings</Action>"#,
        xml_escape(settings.display_name),
        xml_escape(settings.email)
    );
    if published.ews || published.oab {
        for (kind, endpoint) in [("EXCH", internal), ("EXPR", external)] {
            let server = xml_escape(endpoint.server);
            xml.push_str(&format!(
                "<Protocol><Type>{kind}</Type><Server>{server}</Server><SSL>On</SSL>"
            ));
            if published.ews {
                let ews = xml_escape(endpoint.ews_url);
                xml.push_str(&format!("<ASUrl>{ews}</ASUrl><EwsUrl>{ews}</EwsUrl>"));
            }
            if published.oab {
                xml.push_str(&format!(
                    "<OABUrl>{}</OABUrl>",
                    xml_escape(endpoint.oab_url)
                ));
            }
            xml.push_str("</Protocol>");
        }
    }
    if published.mapi_http {
        xml.push_str(&format!(
            r#"<Protocol Type="mapiHttp" Version="1">
<MailStore><InternalUrl>{}</InternalUrl><ExternalUrl>{}</ExternalUrl></MailStore>
<AddressBook><InternalUrl>{}</InternalUrl><ExternalUrl>{}</ExternalUrl></AddressBook>
</Protocol>"#,
            xml_escape(internal.mapi_mail_store_url),
            xml_escape(external.mapi_mail_store_url),
            xml_escape(internal.mapi_address_book_url),
            xml_escape(external.mapi_address_book_url)
        ));
    }
    xml.push_str("</Account></Response></Autodiscover>");
    bounded(xml)
}

// Keep the requested setting names and the response values in the same order.
const SETTING_NAMES: [&str; 8] = [
    "UserDisplayName",
    "AutoDiscoverSMTPAddress",
    "InternalRpcClientServer",
    "ExternalMailboxServer",
    "InternalEwsUrl",
    "ExternalEwsUrl",
    "InternalOABUrl",
    "ExternalOABUrl",
];

/// Build a one-mailbox SOAP GetUserSettings request for an HTTPS .svc endpoint.
pub fn build_get_user_settings_request(
    email: &str,
    endpoint: &str,
) -> Result<String, AutodiscoverError> {
    validate_email(email)?;
    if endpoint.len() > MAX_BODY_BYTES {
        return Err(TooLarge);
    }
    if !https_endpoint(endpoint) {
        return Err(InvalidEndpoint);
    }
    let mut xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns="{SOAP_NS}">
<s:Header><RequestedServerVersion>Exchange2013</RequestedServerVersion>
<a:Action s:mustUnderstand="1">{SOAP_NS}/Autodiscover/GetUserSettings</a:Action>
<a:To s:mustUnderstand="1">{}</a:To></s:Header>
<s:Body><GetUserSettingsRequestMessage><Request>
<Users><User><Mailbox>{}</Mailbox></User></Users><RequestedSettings>"#,
        xml_escape(endpoint),
        xml_escape(email)
    );
    for name in SETTING_NAMES {
        xml.push_str(&format!("<Setting>{name}</Setting>"));
    }
    xml.push_str(
        "</RequestedSettings></Request></GetUserSettingsRequestMessage></s:Body></s:Envelope>",
    );
    bounded(xml)
}

/// Build the successful single-user reply for the settings requested above.
pub fn build_get_user_settings_response(
    settings: &Settings<'_>,
) -> Result<String, AutodiscoverError> {
    settings.validate()?;
    let mut xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:i="http://www.w3.org/2001/XMLSchema-instance" xmlns="{SOAP_NS}">
<s:Header><a:Action s:mustUnderstand="1">{SOAP_NS}/Autodiscover/GetUserSettingsResponse</a:Action></s:Header>
<s:Body><GetUserSettingsResponseMessage><Response>
<ErrorCode>NoError</ErrorCode><ErrorMessage/>
<UserResponses><UserResponse><ErrorCode>NoError</ErrorCode><ErrorMessage/>
<UserSettingErrors/><UserSettings>"#
    );
    let values = [
        settings.display_name,
        settings.email,
        settings.internal.server,
        settings.external.server,
        settings.internal.ews_url,
        settings.external.ews_url,
        settings.internal.oab_url,
        settings.external.oab_url,
    ];
    for (name, value) in SETTING_NAMES.into_iter().zip(values) {
        xml.push_str(&format!(
            r#"<UserSetting i:type="StringSetting"><Name>{name}</Name><Value>{}</Value></UserSetting>"#,
            xml_escape(value)
        ));
    }
    xml.push_str("</UserSettings></UserResponse></UserResponses></Response></GetUserSettingsResponseMessage></s:Body></s:Envelope>");
    bounded(xml)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(email: &str) -> String {
        format!(
            r#"<Autodiscover xmlns="{REQUEST_NS}">
<Request><EMailAddress>{email}</EMailAddress>
<AcceptableResponseSchema>{RESPONSE_NS}</AcceptableResponseSchema></Request>
</Autodiscover>"#
        )
    }

    fn settings() -> Settings<'static> {
        Settings {
            email: "Sam&Co@example.org",
            display_name: "Sam <Admin> & \"Co\" 'A'",
            internal: Endpoints {
                server: "inside.example.org",
                ews_url: "https://inside.example.org/EWS/Exchange.asmx",
                oab_url: "https://inside.example.org/OAB/",
                mapi_mail_store_url: "https://inside.example.org/mapi/emsmdb/",
                mapi_address_book_url: "https://inside.example.org/mapi/nspi/",
            },
            external: Endpoints {
                server: "mail.example.org",
                ews_url: "https://mail.example.org:443/EWS/Exchange.asmx?a=1&b=2",
                oab_url: "https://mail.example.org/OAB/",
                mapi_mail_store_url: "https://mail.example.org/mapi/emsmdb/?a=1&b=2",
                mapi_address_book_url: "https://mail.example.org/mapi/nspi/",
            },
        }
    }

    #[test]
    fn reads_outlook_request_and_expands_references_once() {
        let body = format!(
            "\u{feff}<?xml version='1.0' encoding=\"UTF-8\" standalone='yes'?>\r\n{}",
            request(" A&amp;amp&#x2b;B&#64;example.org ")
        );
        let parsed = parse_pox_request(body.as_bytes()).unwrap();
        assert_eq!(parsed.email, "A&amp+B@example.org");
        assert_eq!(parsed.acceptable_response_schema, RESPONSE_NS);
    }

    #[test]
    fn binds_the_request_namespace_and_matches_whole_names() {
        let body = format!(
            r#"<p:Autodiscover xmlns:p = '{REQUEST_NS}' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
<p:Request><p:EMailAddress>sam@example.org</p:EMailAddress>
<p:AcceptableResponseSchema>{RESPONSE_NS}</p:AcceptableResponseSchema>
</p:Request></p:Autodiscover>"#
        );
        assert_eq!(
            parse_pox_request(body.as_bytes()).unwrap().email,
            "sam@example.org"
        );
        for bad in [
            body.replace(REQUEST_NS, "urn:unrelated"),
            body.replace("xmlns:p", "xmlns:q"),
            body.replace("p:Request", "p:RequestExtra"),
            body.replace("</p:Request>", "</Request>"),
            body.replace("xmlns:p", "xmlns:p='other' xmlns:p"),
        ] {
            assert_eq!(parse_pox_request(bad.as_bytes()), Err(InvalidXml));
        }
    }

    #[test]
    fn refuses_all_declarations_and_never_resolves_entities() {
        let body = request("sam@example.org");
        for markup in [
            "<!DOCTYPE Autodiscover SYSTEM 'https://example.org/dtd'>",
            "<!DOCTYPE Autodiscover [<!ENTITY x 'sam'>]>",
            "<!ENTITY x SYSTEM 'file:///private'>",
            "<!dOcTyPe Autodiscover>",
            "<!DTD>",
            "<![CDATA[x]]>",
            "<!-- ignored -->",
        ] {
            for xml in [
                format!("{markup}{body}"),
                request(&format!("{markup}sam@example.org")),
                format!("{body}{markup}"),
            ] {
                assert_eq!(parse_pox_request(xml.as_bytes()), Err(ForbiddenMarkup));
            }
        }
        for name in [
            "&x;",
            "&amp",
            "&#0;",
            "&#xD800;",
            "&#x110000;",
            "&#x;",
            "&#+64;",
        ] {
            assert_eq!(
                parse_pox_request(request(&format!("{name}@example.org")).as_bytes()),
                Err(InvalidXml)
            );
        }
    }

    #[test]
    fn rejects_ambiguous_incomplete_and_trailing_documents() {
        let body = request("sam@example.org");
        for bad in [
            String::new(),
            body.replace("<Request>", ""),
            body.replace(
                "</Request>",
                "<EMailAddress>x@example.org</EMailAddress></Request>",
            ),
            body.replace("sam@", "<User>sam</User>@"),
            body.replace("</EMailAddress>", "</EmailAddress>"),
            body.replace("</Autodiscover>", ""),
            body.replace("<Request>", "<?process data?><Request>"),
            format!("{body}{body}"),
            format!("{body}\0"),
            format!("{body}extra"),
            format!("<?xml version='1.0' encoding='UTF-16'?>{body}"),
        ] {
            assert!(parse_pox_request(bad.as_bytes()).is_err());
        }
        assert_eq!(parse_pox_request(&[0xff]), Err(InvalidXml));
        assert_eq!(
            parse_pox_request(body.replace(RESPONSE_NS, "https://example.org").as_bytes()),
            Err(UnsupportedSchema)
        );
        for i in 0..body.len() {
            assert!(parse_pox_request(&body.as_bytes()[..i]).is_err());
        }
    }

    #[test]
    fn limits_input_and_final_escaped_output() {
        let mut body = request("a@b.example").into_bytes();
        body.resize(MAX_BODY_BYTES, b' ');
        assert!(parse_pox_request(&body).is_ok());
        body.push(b' ');
        assert_eq!(parse_pox_request(&body), Err(TooLarge));

        let large = "&".repeat(MAX_BODY_BYTES / 4);
        let s = Settings {
            display_name: &large,
            ..settings()
        };
        assert_eq!(build_pox_response(&s), Err(TooLarge));
        assert_eq!(build_get_user_settings_response(&s), Err(TooLarge));
        assert_eq!(
            build_get_user_settings_request(s.email, &format!("https://example.org/?{large}")),
            Err(TooLarge)
        );
    }

    #[test]
    fn checks_addresses_at_every_entry_point() {
        let long = format!("{}@example.org", "a".repeat(65));
        for email in [
            "",
            "a",
            "@example.org",
            "a@",
            "x@y@example.org",
            "x@localhost",
            "a b@example.org",
            ".a@example.org",
            "a..b@example.org",
            "a.@example.org",
            "a@-example.org",
            "a@b..org",
            "a@b_.org",
            "a@b.org.",
            "a@b.123",
            "a@host.LOCAL",
            "a@127.0x1",
            "a@example.org\nBcc:x",
            &long,
        ] {
            let s = Settings {
                email,
                ..settings()
            };
            assert_eq!(
                parse_pox_request(request(email).as_bytes()),
                Err(InvalidEmail)
            );
            assert_eq!(build_pox_response(&s), Err(InvalidEmail));
            assert_eq!(
                build_get_user_settings_request(email, s.internal.ews_url),
                Err(InvalidEmail)
            );
            assert_eq!(build_get_user_settings_response(&s), Err(InvalidEmail));
        }
    }

    fn assert_invalid_settings(s: &Settings<'_>, input: &str) {
        assert_eq!(build_pox_response(s), Err(InvalidEndpoint), "{input}");
        assert_eq!(
            build_get_user_settings_response(s),
            Err(InvalidEndpoint),
            "{input}"
        );
    }

    fn assert_invalid_url(url: &str) {
        let mut s = settings();
        s.external.ews_url = url;
        assert_invalid_settings(&s, url);
        assert_eq!(
            build_get_user_settings_request(s.email, url),
            Err(InvalidEndpoint),
            "{url}"
        );
        let mut s = settings();
        s.internal.oab_url = url;
        assert_invalid_settings(&s, url);
    }

    #[test]
    fn rejects_ip_literals_and_local_names_on_both_networks() {
        for host in [
            "127.0.0.1",
            "0.0.0.0",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "100.64.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "198.18.0.1",
            "8.8.8.8",
            "[::]",
            "[::1]",
            "[fe80::1]",
            "[fd00::1]",
            "[ff02::1]",
            "[2001:db8::1]",
            "[::ffff:127.0.0.1]",
            "[::127.0.0.1]",
            "[64:ff9b::a9fe:a9fe]",
            "[2606:4700:4700::1111]",
            "localhost",
            "metadata",
            "mail.LocalHost",
            "mail.LocalDomain",
            "metadata.google.internal",
            "mail.LOCAL",
            "mail.123",
            "2130706433",
            "0177.0.0.1",
            "0x7f000001",
            "0x7f.0.0.1",
            "127.0X1",
            "0x7f.0x0.0x0.0x1",
        ] {
            assert_invalid_url(&format!("https://{host}/ews"));
            assert_invalid_url(&format!("https://{host}:443/ews"));
        }
    }

    #[test]
    fn server_fields_require_bare_dns_names() {
        for server in [
            "[::1]",
            "[2606:4700:4700::1111]",
            "[mail.example.org]",
            "8.8.8.8",
            "mail.example.org:443",
            "metadata",
        ] {
            let mut s = settings();
            s.internal.server = server;
            assert_invalid_settings(&s, server);
            let mut s = settings();
            s.external.server = server;
            assert_invalid_settings(&s, server);
        }
    }

    #[test]
    fn rejects_percent_encoded_ascii_controls_in_paths_and_queries() {
        for byte in (0..=0x1f).chain([0x7f]) {
            assert_invalid_url(&format!("https://mail.example.org/a%{byte:02X}b"));
            assert_invalid_url(&format!("https://mail.example.org/?q=%{byte:02x}"));
        }
        let url = "https://mail.example.org/a%20b?q=%C3%A9";
        let xml = build_get_user_settings_request(settings().email, url).unwrap();
        assert!(xml.contains(url));
    }

    #[test]
    fn endpoint_brackets_require_percent_encoding_in_paths_and_queries() {
        assert_invalid_url("https://mail.example.org/[ews]");
        assert_invalid_url("https://mail.example.org/ews?q[]=a");
        let url = "https://mail.example.org/%5Bews%5D?q%5B%5D=a";
        let xml = build_get_user_settings_request(settings().email, url).unwrap();
        assert!(xml.contains(url));
    }

    #[test]
    fn rejects_insecure_or_ambiguous_endpoints_and_xml_controls() {
        for url in [
            "http://example.org",
            "ftp://example.org",
            "//example.org",
            "https://",
            "https:///ews",
            "https://a:b@example.org",
            "https://example.org:0",
            "https://example.org:65536",
            "https://[bad]",
            "https://a\\b",
            "https://a b",
            "https://example.org/\0",
            "https://example.org/%xx",
            "https://example.org/%FF",
            "https://example.org/#fragment",
        ] {
            assert_invalid_url(url);
        }
        let mut s = settings();
        s.internal.mapi_address_book_url = "http://example.org";
        assert_eq!(build_pox_response(&s), Err(InvalidEndpoint));
        let mut s = settings();
        s.display_name = "bad\0name";
        assert_eq!(build_pox_response(&s), Err(InvalidXml));
        assert_eq!(build_get_user_settings_response(&s), Err(InvalidXml));
    }

    #[test]
    fn advertises_both_networks_and_escapes_dynamic_text() {
        let xml = build_pox_response(&settings()).unwrap();
        assert!(xml.contains(
            "<DisplayName>Sam &lt;Admin&gt; &amp; &#34;Co&#34; &#39;A&#39;</DisplayName>"
        ));
        assert!(xml
            .contains("<AutoDiscoverSMTPAddress>Sam&amp;Co@example.org</AutoDiscoverSMTPAddress>"));
        assert!(xml.contains("<Type>EXCH</Type><Server>inside.example.org</Server>"));
        assert!(xml.contains("<Type>EXPR</Type><Server>mail.example.org</Server>"));
        assert!(xml.contains("<OABUrl>https://inside.example.org/OAB/</OABUrl>"));
        assert!(xml.contains(
            "<EwsUrl>https://mail.example.org:443/EWS/Exchange.asmx?a=1&amp;b=2</EwsUrl>"
        ));
        assert!(xml.contains(r#"<Protocol Type="mapiHttp" Version="1">"#));
        assert!(xml.contains("<MailStore><InternalUrl>https://inside.example.org/mapi/emsmdb/</InternalUrl><ExternalUrl>https://mail.example.org/mapi/emsmdb/?a=1&amp;b=2</ExternalUrl>"));
        assert!(xml.contains("<AddressBook><InternalUrl>https://inside.example.org/mapi/nspi/</InternalUrl><ExternalUrl>https://mail.example.org/mapi/nspi/</ExternalUrl>"));
        assert!(xml.ends_with("</Protocol></Account></Response></Autodiscover>"));
    }

    #[test]
    fn service_selection_omits_unavailable_urls_and_empty_protocols() {
        let settings = settings();
        for ews in [false, true] {
            for oab in [false, true] {
                for mapi_http in [false, true] {
                    let protocols = PublishedProtocols {
                        ews,
                        oab,
                        mapi_http,
                    };
                    let xml = build_pox_response_for(&settings, protocols).unwrap();
                    assert!(xml.contains(
                        "<AutoDiscoverSMTPAddress>Sam&amp;Co@example.org</AutoDiscoverSMTPAddress>"
                    ));
                    assert_eq!(
                        xml.matches("<Protocol>").count(),
                        if ews || oab { 2 } else { 0 }
                    );
                    for kind in ["EXCH", "EXPR"] {
                        assert_eq!(xml.contains(&format!("<Type>{kind}</Type>")), ews || oab);
                    }
                    assert_eq!(xml.contains("<ASUrl>"), ews);
                    assert_eq!(xml.contains("<EwsUrl>"), ews);
                    assert_eq!(xml.contains("/EWS/"), ews);
                    assert_eq!(xml.contains("<OABUrl>"), oab);
                    assert_eq!(xml.contains("/OAB/"), oab);
                    assert_eq!(xml.contains(r#"<Protocol Type="mapiHttp""#), mapi_http);
                    assert_eq!(xml.contains("/mapi/"), mapi_http);
                    assert!(xml.ends_with("</Account></Response></Autodiscover>"));
                }
            }
        }
    }

    #[test]
    fn builds_matching_soap_envelopes() {
        let s = settings();
        let req = build_get_user_settings_request(
            s.email,
            "https://mail.example.org:443/autodiscover.svc?a=1&b=2",
        )
        .unwrap();
        assert!(req.contains("https://mail.example.org:443/autodiscover.svc?a=1&amp;b=2</a:To>"));
        assert!(req.contains("<GetUserSettingsRequestMessage>"));
        assert!(req.contains("<Mailbox>Sam&amp;Co@example.org</Mailbox>"));
        let reply = build_get_user_settings_response(&s).unwrap();
        assert!(reply.contains("<GetUserSettingsResponseMessage>"));
        assert!(reply.contains("<Name>UserDisplayName</Name><Value>Sam &lt;Admin&gt; &amp; &#34;Co&#34; &#39;A&#39;</Value>"));
        assert!(reply.contains("<Name>ExternalEwsUrl</Name><Value>https://mail.example.org:443/EWS/Exchange.asmx?a=1&amp;b=2</Value>"));
        for name in SETTING_NAMES {
            assert!(req.contains(&format!("<Setting>{name}</Setting>")));
            assert!(reply.contains(&format!("<Name>{name}</Name>")));
        }
        assert!(reply.ends_with("</GetUserSettingsResponseMessage></s:Body></s:Envelope>"));
    }
}
