//! Verify tracking credentials and requests with the fixture public key.
//! The signed URI, registration, flow and relay must agree with the issued
//! request. Neither binding may publish extra cookies, fields or redirects.
use super::*;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use std::io::Read;

const ROOT: &str = "https://auth.idfed3.test";
const ISSUER: &str = "https://auth.idfed3.test/saml/metadata";
const DESTINATION: &str = "https://idp.idfed3.test/sso";
const POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const ALGORITHM: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const CERT: &[u8] = include_bytes!("../../../../tests/conformance/identity-saml/sp-cert.pem");
const PUBLIC: &[u8] = include_bytes!("../../../../tests/conformance/identity-saml/sp-public.der");

pub fn metadata() -> Result<Expected, Err> {
    let cert = STANDARD.encode(openssl::x509::X509::from_pem(CERT)?.to_der()?);
    let xml = format!(
        concat!(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{}">"#,
            r#"<SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">"#,
            r##"<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{}</X509Certificate></X509Data></KeyInfo></KeyDescriptor>"##,
            r#"<AssertionConsumerService Binding="{}" Location="{}/auth/saml/idfed3/acs" index="1" isDefault="true"/>"#,
            "</SPSSODescriptor></EntityDescriptor>"
        ),
        ISSUER, cert, POST, ROOT
    );
    Ok((
        200,
        json!({"content-type":"application/samlmetadata+xml","cache-control":"no-store"}),
        json!(xml),
    ))
}

pub fn session(method: &str, cookie: Option<&str>) -> Expected {
    let mut headers = json!({"location":"/"});
    if let Some(cookie) = cookie {
        headers["set-cookie"] = json!([cookie]);
    }
    let text = if method == "GET" {
        headers["content-type"] = json!("text/html; charset=utf-8");
        "<a href=\"/\">Found</a>.\n\n"
    } else {
        ""
    };
    (302, headers, json!(text))
}

pub fn head(reply: Reply, started: i64, path: &str) -> Result<(), Err> {
    Tracking {
        started,
        entity: flows::ENTITY,
        path,
        post: true,
        legacy: false,
        link: None,
    }
    .verify_response(reply, true)
}

fn continuation_headers(cookies: &[String]) -> Value {
    let csp = "default-src; script-src 'sha256-AjPdJSbZmeWHnEc5ykvJFay8FTWeTeRbs9dutfZ0HqE='; reflected-xss block; referrer no-referrer;";
    json!({"content-type":"text/html","content-security-policy":csp,"set-cookie":cookies})
}

pub fn login(
    reply: Reply,
    started: i64,
    entity: &str,
    path: &str,
    post: bool,
    legacy: bool,
) -> Result<(), Err> {
    let spec = Tracking {
        started,
        entity,
        path,
        post,
        legacy,
        link: None,
    };
    spec.verify(reply)
}

pub fn link(reply: Reply, started: i64, id: &str, cookie: &str, post: bool) -> Result<(), Err> {
    let spec = Tracking {
        started,
        entity: flows::ENTITY,
        path: "/auth/saml/idfed3/link",
        post,
        legacy: false,
        link: Some((id, cookie)),
    };
    spec.verify(reply)
}

struct Tracking<'a> {
    started: i64,
    entity: &'a str,
    path: &'a str,
    post: bool,
    legacy: bool,
    link: Option<(&'a str, &'a str)>,
}

impl Tracking<'_> {
    fn signature(&self, input: &[u8], signature: &[u8]) -> Result<(), Err> {
        let (algorithm, public) = if self.legacy {
            (
                &ring::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                include_bytes!("../../../../tests/conformance/identity-saml/legacy-sp-public.der")
                    .as_slice(),
            )
        } else {
            (&ring::signature::RSA_PKCS1_2048_8192_SHA256, PUBLIC)
        };
        ring::signature::UnparsedPublicKey::new(algorithm, public)
            .verify(input, signature)
            .map_err(|_| "SAML signature invalid".into())
    }

    fn verify(&self, reply: Reply) -> Result<(), Err> {
        self.verify_response(reply, false)
    }

    fn verify_response(&self, reply: Reply, head: bool) -> Result<(), Err> {
        let mut cookies = vec![];
        if let Some((_, cookie)) = self.link {
            cookies.push(cookie.to_owned());
        }
        let cookie = reply.1["set-cookie"][cookies.len()]
            .as_str()
            .ok_or("no SAML tracking cookie")?;
        let (relay, token) = cookie
            .strip_prefix("saml_")
            .and_then(|s| s.split(';').next())
            .and_then(|s| s.split_once('='))
            .ok_or("wrong tracking cookie")?;
        if URL_SAFE_NO_PAD.decode(relay)?.len() != 42 {
            return Err("tracking entropy differs".into());
        }
        let parts = token.split('.').collect::<Vec<_>>();
        let [protected, payload, signature] = parts.as_slice() else {
            return Err("invalid tracking JWT".into());
        };
        self.signature(
            format!("{protected}.{payload}").as_bytes(),
            &URL_SAFE_NO_PAD.decode(signature)?,
        )?;
        let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(protected)?)?;
        check::same(
            "tracking header",
            &json!({"alg":"RS256","typ":"JWT"}),
            &header,
        )?;
        let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?;
        let id = claims["id"].as_str().ok_or("missing request ID")?;
        if id.len() != 43
            || !id.starts_with("id-")
            || !id[3..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("request ID format differs".into());
        }
        let iat = claims["iat"]
            .as_i64()
            .filter(|n| (self.started..=jiff::Timestamp::now().as_second()).contains(n))
            .ok_or("invalid tracking issue time")?;
        let registration = if self.entity == "idfed3-sentinel" {
            34102
        } else {
            34101
        };
        let purpose = if self.link.is_some() { "link" } else { "login" };
        check::same(
            "tracking claims",
            &json!({"iss":ROOT,"sub":relay,"aud":[ROOT],"exp":iat+90,"nbf":iat,"iat":iat,
            "id":id,"uri":self.path,"saml-authn-request":true,"purpose":purpose,"reg":registration,
            "flow":self.link.map(|(flow,_)|flow)}),
            &claims,
        )?;

        let segment = self.entity.replace('/', "%2F");
        let scope = format!("/auth/saml/{segment}/acs");
        cookies.push(format!(
            "saml_{relay}={token}; Path={scope}; Max-Age=90; HttpOnly; SameSite=None; Secure"
        ));
        if head {
            // HEAD has the same tracked request but no XML or response entity.
            let mut headers = continuation_headers(&cookies);
            let length = reply.1.get("content-length");
            println!("HEAD framing content-length present={}", length.is_some());
            if length.is_some() {
                headers["content-length"] = json!("0");
            }
            return verify(self.path, reply, (200, headers, json!("")));
        }
        let (xml, expected) = if self.post {
            self.post_binding(&reply.2, id, relay, &cookies)?
        } else {
            self.redirect(&reply.1, relay, &cookies)?
        };
        let instant = attribute(&xml, "IssueInstant")?;
        if instant.parse::<jiff::Timestamp>()?.as_second() != iat || !instant.ends_with('Z') {
            return Err("request and tracking timestamps disagree".into());
        }
        let expected_xml = format!(
            concat!(
                r#"<samlp:AuthnRequest xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
                r#"ID="{}" Version="2.0" IssueInstant="{}" Destination="{}" AssertionConsumerServiceURL="{}{}" ProtocolBinding="{}">"#,
                r#"<saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">{}</saml:Issuer>"#,
                r#"<samlp:NameIDPolicy AllowCreate="true"/></samlp:AuthnRequest>"#
            ),
            id, instant, DESTINATION, ROOT, scope, POST, ISSUER
        );
        if xml != expected_xml {
            return Err("unexpected AuthnRequest envelope".into());
        }
        verify(self.path, reply, expected)
    }

    fn redirect(
        &self,
        headers: &Value,
        relay: &str,
        cookies: &[String],
    ) -> Result<(String, Expected), Err> {
        let location = headers["location"].as_str().ok_or("no SAML redirect")?;
        let query = location.split_once('?').ok_or("missing redirect query")?.1;
        let (signed, _) = query
            .rsplit_once("&Signature=")
            .ok_or("missing signature")?;
        let fields = form_urlencoded::parse(query.as_bytes()).collect::<Vec<_>>();
        let [(_, request), _, _, (_, signature)] = fields.as_slice() else {
            return Err("redirect field count".into());
        };
        self.signature(signed.as_bytes(), &STANDARD.decode(signature.as_bytes())?)?;
        let query = form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("SAMLRequest", request.as_ref()),
                ("RelayState", relay),
                ("SigAlg", ALGORITHM),
                ("Signature", signature.as_ref()),
            ])
            .finish();
        let compressed = STANDARD.decode(request.as_bytes())?;
        let mut xml = String::new();
        flate2::read::DeflateDecoder::new(compressed.as_slice()).read_to_string(&mut xml)?;
        Ok((
            xml,
            (
                302,
                json!({"location":format!("{DESTINATION}?{query}"),"set-cookie":cookies}),
                json!(""),
            ),
        ))
    }

    fn post_binding(
        &self,
        raw: &str,
        id: &str,
        relay: &str,
        cookies: &[String],
    ) -> Result<(String, Expected), Err> {
        let encoded = raw
            .split_once("name=\"SAMLRequest\" value=\"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .ok_or("missing POST form")?
            .0;
        let bytes = STANDARD.decode(html_escape::decode_html_entities(encoded).as_bytes())?;
        let encoded = STANDARD.encode(&bytes).replace('+', "&#43;");
        let mut xml = String::from_utf8(bytes)?;
        verify_post_xml_signature(&xml, id, CERT, &|input, signature| {
            self.signature(input, signature)
        })?;
        let first = xml.find("<ds:Signature ").ok_or("missing signed element")?;
        let last = xml
            .find("</ds:Signature>")
            .ok_or("missing end of signature")?
            + "</ds:Signature>".len();
        if !xml[..first].ends_with("</saml:Issuer>") {
            return Err("signature position".into());
        }
        xml.replace_range(first..last, "");
        let html = format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Continue to your identity provider</title>
</head>
<body>
<main>
<h1>Continue to your identity provider</h1>
<p>If this page does not continue automatically, select Submit.</p>
<form method="post" action="{}" id="SAMLRequestForm">
<input type="hidden" name="SAMLRequest" value="{}" />
<input type="hidden" name="RelayState" value="{}" />
<button id="SAMLSubmitButton" type="submit" value="Submit" aria-label="Submit">
<svg aria-hidden="true" width="5em" height="28" viewBox="0 0 64 28">
<path d="M20 14h24m-9-9 9 9-9 9" stroke="currentColor" stroke-width="2" fill="none"/>
</svg><br>Submit</button>
</form>
<script>document.getElementById('SAMLSubmitButton').style.visibility="hidden";document.getElementById('SAMLRequestForm').submit();</script>
</main>
</body>
</html>"#,
            DESTINATION, encoded, relay
        );
        Ok((xml, (200, continuation_headers(cookies), json!(html))))
    }
}

pub fn attribute<'a>(xml: &'a str, name: &str) -> Result<&'a str, Err> {
    let start = xml
        .find(&format!(" {name}=\""))
        .ok_or("missing AuthnRequest attribute")?
        + name.len()
        + 3;
    Ok(xml[start..]
        .split_once('"')
        .ok_or("unterminated XML attribute")?
        .0)
}
fn verify_post_xml_signature(
    xml: &str,
    id: &str,
    certificate_pem: &[u8],
    verify_signature: &impl Fn(&[u8], &[u8]) -> Result<(), Err>,
) -> Result<(), Err> {
    use bergshamra_c14n::{canonicalize_doc, C14nMode};
    use bergshamra_xml::{uppsala, NodeSet, XmlDocument};
    use sha2::{Digest, Sha256};

    const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
    const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
    const EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
    const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
    const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    const SHA256_URI: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

    let cert = openssl::x509::X509::from_pem(certificate_pem)?;
    let expected = format!(
        "<ds:X509Certificate>{}</ds:X509Certificate>",
        STANDARD.encode(cert.to_der()?)
    );
    if !xml.contains(&expected) {
        return Err("signed request certificate differs".into());
    }
    let doc = uppsala::Parser::new()
        .with_forbid_dtd(true)
        .parse(xml)
        .map_err(|e| format!("POST XML parse: {e}"))?;
    let root = doc.document_element().ok_or("POST XML missing root")?;
    let root_el = doc.element(root).ok_or("POST XML root not element")?;
    if !root_el.matches_name_ns(SAMLP, "AuthnRequest") || root_el.get_attribute("ID") != Some(id) {
        return Err("POST AuthnRequest root/ID differs".into());
    }

    // No duplicate IDs anywhere in the document.
    let mut seen_ids = std::collections::HashSet::new();
    for nid in doc.descendants(doc.root()) {
        if let Some(el) = doc.element(nid) {
            for attr in &el.attributes {
                if attr.name.namespace_uri.is_none()
                    && matches!(&*attr.name.local_name, "ID" | "Id" | "id")
                    && !seen_ids.insert(attr.value.as_ref())
                {
                    return Err("POST duplicate XML ID".into());
                }
            }
        }
    }

    let sigs = XmlDocument::find_elements(&doc, DS, "Signature");
    if sigs.len() != 1 || doc.parent(sigs[0]) != Some(root) {
        return Err("POST Signature count/placement invalid".into());
    }
    let sig_node = sigs[0];
    let si_nodes: Vec<_> = doc
        .children_iter(sig_node)
        .filter(|n| {
            doc.element(*n)
                .is_some_and(|e| e.matches_name_ns(DS, "SignedInfo"))
        })
        .collect();
    let sv_nodes: Vec<_> = doc
        .children_iter(sig_node)
        .filter(|n| {
            doc.element(*n)
                .is_some_and(|e| e.matches_name_ns(DS, "SignatureValue"))
        })
        .collect();
    if si_nodes.len() != 1 || sv_nodes.len() != 1 {
        return Err("POST SignedInfo/SignatureValue missing".into());
    }
    let si_node = si_nodes[0];
    let sv_node = sv_nodes[0];

    let si_children: Vec<_> = doc
        .children_iter(si_node)
        .filter(|n| doc.element(*n).is_some())
        .collect();
    if si_children.len() != 3 {
        return Err("POST SignedInfo structure differs".into());
    }
    let cm = doc.element(si_children[0]).unwrap();
    let sm = doc.element(si_children[1]).unwrap();
    let rf = doc.element(si_children[2]).unwrap();
    if !cm.matches_name_ns(DS, "CanonicalizationMethod")
        || cm.get_attribute("Algorithm") != Some(EXC)
        || !sm.matches_name_ns(DS, "SignatureMethod")
        || sm.get_attribute("Algorithm") != Some(RSA_SHA256)
        || !rf.matches_name_ns(DS, "Reference")
        || rf.get_attribute("URI") != Some(&format!("#{id}"))
    {
        return Err("POST SignedInfo methods/reference differ".into());
    }

    let prefix_list = |parent: uppsala::NodeId| -> Vec<String> {
        doc.children_iter(parent)
            .filter_map(|c| doc.element(c))
            .filter(|e| e.matches_name_ns(EXC, "InclusiveNamespaces"))
            .flat_map(|e| {
                e.get_attribute("PrefixList")
                    .unwrap_or("")
                    .split_ascii_whitespace()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    let c14n_prefixes = prefix_list(si_children[0]);

    let rf_children: Vec<_> = doc
        .children_iter(si_children[2])
        .filter(|n| doc.element(*n).is_some())
        .collect();
    if rf_children.len() != 3 {
        return Err("POST Reference children differ".into());
    }
    let transforms = doc.element(rf_children[0]).unwrap();
    let dm = doc.element(rf_children[1]).unwrap();
    let dv = doc.element(rf_children[2]).unwrap();
    if !transforms.matches_name_ns(DS, "Transforms")
        || !dm.matches_name_ns(DS, "DigestMethod")
        || dm.get_attribute("Algorithm") != Some(SHA256_URI)
        || !dv.matches_name_ns(DS, "DigestValue")
    {
        return Err("POST Reference structure differs".into());
    }
    let tr_nodes: Vec<_> = doc
        .children_iter(rf_children[0])
        .filter(|n| doc.element(*n).is_some())
        .collect();
    if tr_nodes.len() != 2 {
        return Err("POST Transforms count differs".into());
    }
    let t0 = doc.element(tr_nodes[0]).unwrap();
    let t1 = doc.element(tr_nodes[1]).unwrap();
    if !t0.matches_name_ns(DS, "Transform")
        || t0.get_attribute("Algorithm") != Some(ENVELOPED)
        || !t1.matches_name_ns(DS, "Transform")
        || t1.get_attribute("Algorithm") != Some(EXC)
    {
        return Err("POST Transform algorithms differ".into());
    }
    let ref_prefixes = prefix_list(tr_nodes[1]);

    fn strip_subtree(doc: &uppsala::Document<'_>, n: uppsala::NodeId, set: &mut NodeSet) {
        set.remove_id(n);
        for c in doc.children(n) {
            strip_subtree(doc, c, set);
        }
    }
    let mut set = NodeSet::tree_without_comments(root, &doc);
    strip_subtree(&doc, sig_node, &mut set);
    let c14n = canonicalize_doc(&doc, C14nMode::Exclusive, Some(&set), &ref_prefixes)?;
    let digest = Sha256::digest(&c14n);
    let dv_text: String = doc
        .children_iter(rf_children[2])
        .filter_map(|c| doc.text_content(c))
        .collect::<String>()
        .split_ascii_whitespace()
        .collect();
    let expected_digest = STANDARD.decode(dv_text)?;
    if digest[..] != expected_digest[..] {
        return Err("POST DigestValue mismatch".into());
    }

    let si_set = NodeSet::tree_without_comments(si_node, &doc);
    let si_c14n = canonicalize_doc(&doc, C14nMode::Exclusive, Some(&si_set), &c14n_prefixes)?;
    let sv_text: String = doc
        .children_iter(sv_node)
        .filter_map(|c| doc.text_content(c))
        .collect::<String>()
        .split_ascii_whitespace()
        .collect();
    let sig_bytes = STANDARD.decode(sv_text)?;
    verify_signature(&si_c14n, &sig_bytes)
}
