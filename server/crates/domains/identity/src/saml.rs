//! Frozen Go SP profile. The registered ACS cannot reach assertion parsing;
//! this module grants no principal authority from inbound SAML XML.
use crate::sso_cache::Cache;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use setjoin_pg::AuthDb;
use std::{collections::BTreeMap, future::Future, io::Write, sync::Arc};
pub const REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
pub const POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
pub const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
#[allow(clippy::large_enum_variant)]
enum SpSigner {
    Ring(ring::signature::RsaKeyPair),
    Existing(openssl::pkey::PKey<openssl::pkey::Private>),
}
struct Key {
    signer: SpSigner,
    certificate: Vec<u8>,
}
impl Key {
    fn load(cert: &str, key: &str) -> Result<Self, String> {
        let key = openssl::pkey::PKey::private_key_from_pem(
            &std::fs::read(key).map_err(|_| "read SAML key")?,
        )
        .map_err(|_| "parse SAML key")?;
        let rsa = key.rsa().map_err(|_| "SAML private key is not RSA")?;
        let cert = openssl::x509::X509::from_pem(
            &std::fs::read(cert).map_err(|_| "read SAML certificate")?,
        )
        .map_err(|_| "parse SAML certificate")?;
        if !cert
            .public_key()
            .map_err(|_| "SAML public key")?
            .public_eq(&key)
        {
            return Err("SAML certificate/key mismatch".into());
        }
        let signer = match ring::signature::RsaKeyPair::from_der(
            &rsa.private_key_to_der().map_err(|_| "SAML key DER")?,
        ) {
            Ok(pair) => SpSigner::Ring(pair),
            Err(_) => SpSigner::Existing(key),
        };
        Ok(Self {
            signer,
            certificate: cert.to_der().map_err(|_| "SAML certificate DER")?,
        })
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        match &self.signer {
            SpSigner::Ring(pair) => {
                let mut sig = vec![0; pair.public().modulus_len()];
                pair.sign(
                    &ring::signature::RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    data,
                    &mut sig,
                )
                .map_err(|_| "SAML RSA signing failed")?;
                Ok(sig)
            }
            // Existing Go keys outside ring's supported profile must not force
            // a key rotation. Audited OpenSSL owns the complete legacy operation.
            SpSigner::Existing(key) => {
                if key.bits() < 1024 {
                    return Err("SAML RSA signing failed".into());
                }
                let mut signer =
                    openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), key)
                        .map_err(|_| "SAML signer")?;
                signer
                    .set_rsa_padding(openssl::rsa::Padding::PKCS1)
                    .map_err(|_| "SAML RSA padding")?;
                signer
                    .sign_oneshot_to_vec(data)
                    .map_err(|_| "SAML RSA signing failed".into())
            }
        }
    }
    fn jwt(&self, claims: Value) -> Result<String, String> {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        Ok(format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(self.sign(input.as_bytes())?)
        ))
    }
}
pub struct Registration {
    id: i64,
    root: String,
    /// The real ACS URL, `{root}/auth/saml/{idp}/acs` (#546): AuthnRequest target,
    /// tracking-cookie scope, Destination and Recipient.
    acs: url::Url,
    issuer: url::Url,
    destination: String,
    binding: String,
    key: Arc<Key>,
    entity: String,
    pins: Vec<crate::saml_acs::PinnedKey>,
    audiences: Vec<String>,
    jit: bool,
    idp_initiated: bool,
    group_attribute: String,
    attribute_map: BTreeMap<String, String>,
    mappings: Vec<crate::rp::Mapping>,
}
pub struct Registry {
    exec: AuthDb,
    encryption_key: String,
    key: Arc<Key>,
    http: Arc<dyn crate::rp::Http>,
    entries: Cache<Registration>,
}
impl Registry {
    pub async fn load(
        exec: AuthDb,
        cert: &str,
        key: &str,
        encryption_key: &str,
        http: Arc<dyn crate::rp::Http>,
    ) -> Result<Arc<Self>, String> {
        let cert = cert.to_owned();
        let key = key.to_owned();
        let key = tokio::task::spawn_blocking(move || Key::load(&cert, &key))
            .await
            .map_err(|_| "SAML key task")??;
        let registry = Arc::new(Self {
            exec,
            encryption_key: encryption_key.to_owned(),
            key: Arc::new(key),
            http,
            entries: Cache::default(),
        });
        if let Err(error) = registry.reload().await {
            eprintln!("SAML registrations failed closed: {error}");
        }
        Ok(registry)
    }
    pub fn registration(&self, name: &str) -> Option<Arc<Registration>> {
        self.entries.get(name)
    }
    pub fn reload(&self) -> impl Future<Output = Result<(), String>> + '_ {
        self.entries.reload(self.load_entries())
    }

    async fn load_entries(
        &self,
    ) -> Result<(BTreeMap<String, Arc<Registration>>, Vec<String>), String> {
        // Deployment-owned registrations, not user data. Keep the full Go scan:
        // an SQL/decryption/type failure invalidates the complete snapshot.
        let rows = self
            .exec
            .read_contract(
                &crate::sql::SAML_L164,
                &[(&self.encryption_key, setjoin_pg::Type::TEXT)],
            )
            .await
            .map_err(|e| e.message)?;
        let mut entries = BTreeMap::new();
        let mut errors = Vec::new();
        for row in rows {
            let id: i64 = row.try_get(0).map_err(|_| "SAML registration ID")?;
            let name: String = row.try_get(1).map_err(|_| "SAML registration entity")?;
            let metadata: String = row.try_get(2).map_err(|_| "SAML registration metadata")?;
            let idp_sso_url: String = row.try_get(3).map_err(|_| "SAML registration string")?;
            let cert_text: String = row.try_get(4).map_err(|_| "SAML registration string")?;
            let sp: String = row.try_get(5).map_err(|_| "SAML SP entity")?;
            let sp_acs_url: String = row.try_get(6).map_err(|_| "SAML registration string")?;
            let attributes: String = row.try_get(7).map_err(|_| "SAML attribute map")?;
            let attribute_map =
                serde_json::from_str::<Option<BTreeMap<String, String>>>(&attributes)
                    .map_err(|_| "SAML attribute map type")?
                    .unwrap_or_default();
            let jit: bool = row.try_get(8).map_err(|_| "SAML JIT flag")?;
            let group_attribute: String =
                row.try_get(10).map_err(|_| "SAML registration string")?;
            let idp_initiated: bool = row.try_get(12).map_err(|_| "SAML IdP-initiated flag")?;
            let mappings: Option<String> = row.try_get(11).map_err(|_| "SAML group mappings")?;
            let build = async {
                let mappings: Option<Vec<SamlMapping>> =
                    serde_json::from_str(mappings.as_deref().unwrap_or("null"))
                        .map_err(|_| "invalid SAML group mappings")?;
                let full_mappings: Vec<crate::rp::Mapping> = mappings
                    .iter()
                    .flatten()
                    .map(SamlMapping::mapping)
                    .collect();
                if mappings.as_ref().is_some_and(|ms| {
                    ms.len() > 100
                        || ms.iter().any(|m| {
                            m.idp_group.trim().is_empty()
                                || m.idp_group.len() > 1024
                                || m.idp_group.chars().any(char::is_control)
                        })
                }) {
                    return Err("invalid SAML group mappings".to_owned());
                }
                let mut root = url::Url::parse(&sp).map_err(|_| "invalid SAML SP URL")?;
                root.set_path("");
                let root_text = format!(
                    "{}{}{}",
                    &root[..url::Position::BeforePath],
                    root.query().map(|q| format!("?{q}")).unwrap_or_default(),
                    root.fragment().map(|f| format!("#{f}")).unwrap_or_default()
                );
                let bindings = if metadata.trim().is_empty() {
                    None
                } else {
                    Some(match parse_metadata(&metadata) {
                        Ok(bindings) => bindings,
                        Err(_) => {
                            let url =
                                url::Url::parse(&metadata).map_err(|_| "invalid SAML metadata")?;
                            if (url.scheme() != "https") || url.host_str().is_none() {
                                return Err("SAML metadata requires https".into());
                            }
                            // A literal private address is refused before any transport
                            // is asked, whatever transport an embedding supplies.
                            if url
                                .host_str()
                                .and_then(|h| h.trim_matches(['[', ']']).parse().ok())
                                .is_some_and(setjoin_authz::ssrf::blocked)
                            {
                                return Err("SAML metadata destination is not public".into());
                            }
                            let request = http::Request::builder()
                                .uri(url.as_str())
                                .body(Vec::new())
                                .map_err(|_| "SAML metadata request")?;
                            let response = self
                                .http
                                .send(request)
                                .await
                                .map_err(|_| "SAML metadata fetch")?;
                            if response.status().as_u16() >= 400 {
                                return Err("SAML metadata status".into());
                            }
                            // The 1 MiB cap holds for any transport an embedding supplies.
                            if response.body().len() > crate::rp::MAX_IDP_BODY {
                                return Err("SAML metadata too large".into());
                            }
                            parse_metadata(
                                std::str::from_utf8(response.body())
                                    .map_err(|_| "SAML metadata UTF-8")?,
                            )?
                        }
                    })
                };
                let Some((binding, destination)) = sso_endpoint(bindings.as_ref(), &idp_sso_url)
                else {
                    // A known unusable endpoint withdraws only this row. A reload
                    // error would invalidate the entire watched snapshot.
                    return Ok(None);
                };
                let issuer = root
                    .join("saml/metadata")
                    .map_err(|_| "SAML metadata URL")?;
                let stored_acs = sp_acs_url.trim();
                let acs = if !stored_acs.is_empty() {
                    let parsed = url::Url::parse(stored_acs).map_err(|_| "invalid SAML ACS URL")?;
                    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                        return Err("invalid SAML ACS URL".into());
                    }
                    parsed
                } else {
                    let mut acs = root.clone();
                    acs.set_query(None);
                    acs.set_fragment(None);
                    acs.path_segments_mut()
                        .map_err(|_| "SAML ACS URL")?
                        .clear()
                        .extend(["auth", "saml", name.as_str(), "acs"]);
                    acs
                };
                Ok(Some(Registration {
                    id,
                    root: root_text,
                    acs,
                    audiences: vec![issuer.as_str().to_owned(), sp.clone()],
                    issuer,
                    destination,
                    binding: binding.into(),
                    key: self.key.clone(),
                    entity: name.clone(),
                    pins: crate::saml_acs::parse_pins(&cert_text),
                    jit,
                    idp_initiated,
                    group_attribute,
                    attribute_map,
                    mappings: full_mappings,
                }))
            }
            .await;
            match build {
                Ok(Some(reg)) => {
                    entries.insert(name, Arc::new(reg));
                }
                Ok(None) => eprintln!("SAML registration {id} omitted: unusable SSO endpoint"),
                Err(e) => errors.push(e),
            }
        }
        Ok((entries, errors))
    }
}

fn sso_endpoint(
    bindings: Option<&BTreeMap<String, String>>,
    stored: &str,
) -> Option<(&'static str, String)> {
    let stored = stored.trim();
    let (binding, destination) = match bindings {
        // An explicit URL without metadata uses the existing Redirect profile.
        None => (REDIRECT, stored),
        Some(bindings) => [REDIRECT, POST].into_iter().find_map(|binding| {
            let location = bindings.get(binding)?.trim();
            let destination = if stored.is_empty() { location } else { stored };
            (!destination.is_empty()).then_some((binding, destination))
        })?,
    };
    let url = url::Url::parse(destination).ok()?;
    // URL parsing can repair a missing authority (e.g. https:///path).
    let (scheme, rest) = destination.split_once("://")?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.has_host()
        || !scheme.eq_ignore_ascii_case(url.scheme())
        || rest.starts_with(['/', '\\'])
        || destination.chars().any(char::is_control)
    {
        return None;
    }
    Some((binding, destination.to_owned()))
}

fn parse_metadata(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let doc = roxmltree::Document::parse(raw).map_err(|_| "invalid SAML metadata XML")?;
    let root = doc.root_element();
    let entity = if root.has_tag_name((MD, "EntityDescriptor")) {
        root
    } else if root.has_tag_name((MD, "EntitiesDescriptor")) {
        root.children()
            .find(|n| {
                n.has_tag_name((MD, "EntityDescriptor"))
                    && n.children()
                        .any(|n| n.has_tag_name((MD, "IDPSSODescriptor")))
            })
            .ok_or("no IdP entity")?
    } else {
        return Err("invalid metadata root".into());
    };
    let mut bindings = BTreeMap::new();
    for d in entity
        .children()
        .filter(|n| n.has_tag_name((MD, "IDPSSODescriptor")))
    {
        for s in d
            .children()
            .filter(|n| n.has_tag_name((MD, "SingleSignOnService")))
        {
            bindings
                .entry(s.attribute("Binding").unwrap_or("").to_owned())
                .or_insert_with(|| s.attribute("Location").unwrap_or("").to_owned());
        }
    }
    Ok(bindings)
}
fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn encoded(value: &str) -> String {
    form_urlencoded::byte_serialize(value.as_bytes()).collect()
}
pub struct Authorization {
    pub location: String,
    pub cookie: String,
    pub post: Option<String>,
}
impl Registration {
    pub fn key(&self) -> String {
        format!("saml:{}", self.id)
    }
    pub fn metadata_xml(&self) -> String {
        let cert = STANDARD.encode(&self.key.certificate);
        format!(
            "<EntityDescriptor xmlns=\"{MD}\" entityID=\"{}\"><SPSSODescriptor AuthnRequestsSigned=\"true\" WantAssertionsSigned=\"true\" protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><KeyDescriptor use=\"signing\"><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><X509Data><X509Certificate>{cert}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><AssertionConsumerService Binding=\"{POST}\" Location=\"{}\" index=\"1\" isDefault=\"true\"/></SPSSODescriptor></EntityDescriptor>",
            escape(self.issuer.as_str()),
            escape(self.acs.as_str()),
        )
    }
    /// `purpose` is `login` or `link`; a link names the link flow it belongs to. Both and the
    /// registration id are SP-signed into the tracking JWT and verified at the ACS.
    pub fn authorization(
        &self,
        uri: &str,
        purpose: &str,
        flow: Option<&str>,
    ) -> Result<Authorization, String> {
        let mut id = [0; 20];
        let mut relay = [0; 42];
        SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| "SAML request RNG")?;
        SystemRandom::new()
            .fill(&mut relay)
            .map_err(|_| "SAML relay RNG")?;
        let id = format!(
            "id-{}",
            id.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let relay = URL_SAFE_NO_PAD.encode(relay);
        let now = jiff::Timestamp::now();
        let dt = jiff::tz::Offset::UTC.to_datetime(now);
        let mut instant = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            dt.year(),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        let millis = now.subsec_nanosecond() / 1_000_000;
        if millis != 0 {
            instant.push('.');
            instant.push_str(format!("{millis:03}").trim_end_matches('0'));
        }
        instant.push('Z');
        let xml=format!("<samlp:AuthnRequest xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"{id}\" Version=\"2.0\" IssueInstant=\"{instant}\" Destination=\"{}\" AssertionConsumerServiceURL=\"{}\" ProtocolBinding=\"{POST}\"><saml:Issuer Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:entity\">{}</saml:Issuer><samlp:NameIDPolicy AllowCreate=\"true\"/></samlp:AuthnRequest>",escape(&self.destination),escape(self.acs.as_str()),escape(self.issuer.as_str()));
        let tracked=self.key.jwt(json!({"iss":self.root,"sub":relay,"aud":[self.root],"exp":now.as_second()+90,"nbf":now.as_second(),"iat":now.as_second(),"id":id,"uri":uri,"saml-authn-request":true,"purpose":purpose,"reg":self.id,"flow":flow}))?;
        let cookie = format!(
            "saml_{relay}={tracked}; Path={}; Max-Age=90; HttpOnly; SameSite=None; Secure",
            self.acs.path()
        );
        if self.binding == POST {
            let xml = self.sign_post(&xml, &id)?;
            let action = if self.destination.split_once(':').is_some_and(|(scheme, _)| {
                !matches!(
                    scheme.to_ascii_lowercase().as_str(),
                    "http" | "https" | "mailto"
                )
            }) {
                "#ZgotmplZ"
            } else {
                &self.destination
            };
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
<input type="hidden" name="RelayState" value="{relay}" />
<button id="SAMLSubmitButton" type="submit" value="Submit" aria-label="Submit">
<svg aria-hidden="true" width="5em" height="28" viewBox="0 0 64 28">
<path d="M20 14h24m-9-9 9 9-9 9" stroke="currentColor" stroke-width="2" fill="none"/>
</svg><br>Submit</button>
</form>
<script>document.getElementById('SAMLSubmitButton').style.visibility="hidden";document.getElementById('SAMLRequestForm').submit();</script>
</main>
</body>
</html>"#,
                html_attribute(action),
                html_attribute(&STANDARD.encode(xml))
            );
            return Ok(Authorization {
                location: self.destination.clone(),
                cookie,
                post: Some(html),
            });
        }
        let mut zip = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        zip.write_all(xml.as_bytes()).map_err(|_| "SAML deflate")?;
        let data = zip.finish().map_err(|_| "SAML deflate")?;
        let mut destination =
            url::Url::parse(&self.destination).map_err(|_| "SAML redirect URL")?;
        let prefix = destination
            .query()
            .filter(|s| !s.is_empty())
            .map(|s| format!("{s}&"))
            .unwrap_or_default();
        let signed = format!(
            "SAMLRequest={}&RelayState={relay}&SigAlg={}",
            encoded(&STANDARD.encode(data)),
            encoded(RSA_SHA256)
        );
        destination.set_query(Some(&format!(
            "{prefix}{signed}&Signature={}",
            encoded(&STANDARD.encode(self.key.sign(signed.as_bytes())?))
        )));
        Ok(Authorization {
            location: destination.to_string(),
            cookie,
            post: None,
        })
    }
}

fn html_attribute(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
        .replace('+', "&#43;")
}
fn remove_subtree(
    doc: &bergshamra_xml::uppsala::Document<'_>,
    id: bergshamra_xml::uppsala::NodeId,
    set: &mut bergshamra_xml::NodeSet,
) {
    set.remove_id(id);
    for child in doc.children(id) {
        remove_subtree(doc, child, set);
    }
}
impl Registration {
    fn sign_post(&self, xml: &str, id: &str) -> Result<String, String> {
        use bergshamra_c14n::{canonicalize_doc, C14nMode};
        use bergshamra_xml::{uppsala, NodeSet, XmlDocument};
        use sha2::{Digest, Sha256};

        const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
        // All XML here is constructed by this profile, escaped before parsing.
        // The sole reference is this new request's ID, never a URL or file.
        let signature = format!("<ds:Signature xmlns:ds=\"{DS}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><ds:SignatureMethod Algorithm=\"{RSA_SHA256}\"/><ds:Reference URI=\"#{id}\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>", STANDARD.encode(&self.key.certificate));
        let template = xml.replacen("</saml:Issuer>", &format!("</saml:Issuer>{signature}"), 1);

        let doc = uppsala::Parser::new()
            .with_forbid_dtd(true)
            .parse(&template)
            .map_err(|e| format!("SAML request XML parse: {e}"))?;
        let root = doc
            .document_element()
            .ok_or_else(|| "SAML request root missing".to_owned())?;
        let sig_node = XmlDocument::find_element(&doc, DS, "Signature")
            .ok_or_else(|| "SAML request signature missing".to_owned())?;
        let mut set = NodeSet::tree_without_comments(root, &doc);
        remove_subtree(&doc, sig_node, &mut set);
        let c14n = canonicalize_doc(&doc, C14nMode::Exclusive, Some(&set), &[] as &[&str])
            .map_err(|e| format!("SAML request canonicalization: {e}"))?;
        let digest_b64 = STANDARD.encode(Sha256::digest(&c14n));

        let with_digest = template.replacen(
            "<ds:DigestValue/>",
            &format!("<ds:DigestValue>{digest_b64}</ds:DigestValue>"),
            1,
        );
        let doc2 = uppsala::Parser::new()
            .with_forbid_dtd(true)
            .parse(&with_digest)
            .map_err(|e| format!("SAML signed XML parse: {e}"))?;
        let si_node = XmlDocument::find_element(&doc2, DS, "SignedInfo")
            .ok_or_else(|| "SAML SignedInfo missing".to_owned())?;
        let si_set = NodeSet::tree_without_comments(si_node, &doc2);
        let si_c14n = canonicalize_doc(&doc2, C14nMode::Exclusive, Some(&si_set), &[] as &[&str])
            .map_err(|e| format!("SAML SignedInfo canonicalization: {e}"))?;
        let sig_b64 = STANDARD.encode(self.key.sign(&si_c14n)?);

        Ok(with_digest.replacen(
            "<ds:SignatureValue/>",
            &format!("<ds:SignatureValue>{sig_b64}</ds:SignatureValue>"),
            1,
        ))
    }
}

impl Registration {
    /// The SP-signed claims of a JWT this SP issued (tracking cookie or SP session),
    /// after its RS256 signature verifies under the SP key. Nothing else is checked.
    fn sp_jwt_claims(&self, raw: &str) -> Option<Value> {
        let parts: Vec<_> = raw.split('.').collect();
        if parts.len() != 3 {
            return None;
        }
        let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).ok()?).ok()?;
        if header["alg"] != "RS256" {
            return None;
        }
        let signature = URL_SAFE_NO_PAD.decode(parts[2]).ok()?;
        let input = format!("{}.{}", parts[0], parts[1]);
        {
            match &self.key.signer {
                SpSigner::Ring(pair) => ring::signature::UnparsedPublicKey::new(
                    &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                    pair.public().as_ref(),
                )
                .verify(input.as_bytes(), &signature)
                .ok()?,
                SpSigner::Existing(key) => {
                    if key.bits() < 1024 {
                        return None;
                    }
                    let mut verifier =
                        openssl::sign::Verifier::new(openssl::hash::MessageDigest::sha256(), key)
                            .ok()?;
                    verifier
                        .set_rsa_padding(openssl::rsa::Padding::PKCS1)
                        .ok()?;
                    if !verifier.verify_oneshot(&signature, input.as_bytes()).ok()? {
                        return None;
                    }
                }
            }
        }
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).ok()?).ok()
    }
    /// A pre-existing SP session can skip another IdP redirect. It never
    /// authorizes user data or creates a first-party identity credential.
    pub fn has_session(&self, raw: &str) -> bool {
        let check = || -> Option<()> {
            let claims = self.sp_jwt_claims(raw)?;
            if claims["iss"] != self.root
                || claims["aud"] != self.root
                || claims["saml-session"] != true
            {
                return None;
            }
            for name in ["iss", "aud", "sub", "jti"] {
                if claims
                    .get(name)
                    .is_some_and(|v| !v.is_null() && !v.is_string())
                {
                    return None;
                }
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?
                .as_secs() as i64;
            if !session_unexpired(&claims, now) {
                return None;
            }
            for name in ["iat", "nbf"] {
                let value = match claims.get(name) {
                    None | Some(Value::Null) => 0,
                    Some(value) => value.as_i64()?,
                };
                if value != 0 && now < value {
                    return None;
                }
            }
            if let Some(attributes) = claims.get("attr").filter(|v| !v.is_null()) {
                serde_json::from_value::<BTreeMap<String, Option<Vec<String>>>>(attributes.clone())
                    .ok()?;
            }
            Some(())
        };
        check().is_some()
    }
}

fn session_unexpired(claims: &Value, now: i64) -> bool {
    claims
        .get("exp")
        .is_none_or(|exp| exp.as_i64().is_some_and(|end| now < end))
}

#[path = "saml_flow.rs"]
mod flow;
pub use flow::{audit, relay_target, valid_relay, Consumed, Tracking};
#[path = "saml_listener.rs"]
mod listener;
pub use listener::Listener;

// These configuration structs use Go encoding/json's folded names and null
// no-op behavior; unknown fields are skipped without numeric conversion.
#[derive(Clone, Copy)]
pub(crate) enum ConfigType {
    Text,
    Integer,
}
pub(crate) struct GoConfig<'a>(pub(crate) &'a [(&'a str, ConfigType)]);
impl<'de> serde::de::DeserializeSeed<'de> for GoConfig<'_> {
    type Value = BTreeMap<String, Value>;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        struct Object<'a>(&'a [(&'a str, ConfigType)]);
        impl<'de> serde::de::Visitor<'de> for Object<'_> {
            type Value = BTreeMap<String, Value>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("configuration object or null")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(BTreeMap::new())
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut out = BTreeMap::new();
                while let Some(name) = map.next_key::<String>()? {
                    if let Some((key, kind)) = self.0.iter().find(|(key, _)| *key == name) {
                        let value = match kind {
                            ConfigType::Text => {
                                map.next_value::<Option<String>>()?.map(Value::String)
                            }
                            ConfigType::Integer => map
                                .next_value::<Option<i64>>()?
                                .map(|n| Value::Number(n.into())),
                        };
                        if let Some(value) = value {
                            out.insert((*key).into(), value);
                        }
                    } else {
                        map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(out)
            }
        }
        d.deserialize_any(Object(self.0))
    }
}
struct SamlMapping {
    idp_group: String,
    distribution_group_id: Option<i64>,
    admin_role: Option<String>,
    department_id: Option<i64>,
}
impl SamlMapping {
    fn mapping(&self) -> crate::rp::Mapping {
        crate::rp::Mapping {
            idp_group: self.idp_group.clone(),
            distribution_group_id: self.distribution_group_id,
            admin_role: self.admin_role.clone(),
            department_id: self.department_id,
        }
    }
}
impl<'de> serde::Deserialize<'de> for SamlMapping {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::DeserializeSeed;
        let fields = GoConfig(&[
            ("idp_group", ConfigType::Text),
            ("distribution_group_id", ConfigType::Integer),
            ("admin_role", ConfigType::Text),
            ("department_id", ConfigType::Integer),
        ])
        .deserialize(d)?;
        Ok(Self {
            idp_group: fields
                .get("idp_group")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            distribution_group_id: fields.get("distribution_group_id").and_then(Value::as_i64),
            admin_role: fields
                .get("admin_role")
                .and_then(Value::as_str)
                .map(str::to_owned),
            department_id: fields.get("department_id").and_then(Value::as_i64),
        })
    }
}
fn config_change(raw: &str) -> Option<String> {
    use serde::de::DeserializeSeed;
    let mut d = serde_json::Deserializer::from_str(raw);
    let fields = GoConfig(&[("key", ConfigType::Text)])
        .deserialize(&mut d)
        .ok()?;
    d.end().ok()?;
    fields.get("key").and_then(Value::as_str).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bergshamra_c14n::{canonicalize_doc, C14nMode};
    use bergshamra_xml::{uppsala, NodeSet, XmlDocument};
    use sha2::{Digest, Sha256};

    fn bindings(services: &str) -> BTreeMap<String, String> {
        parse_metadata(&format!(
            r#"<EntityDescriptor xmlns="{MD}"><IDPSSODescriptor>{services}</IDPSSODescriptor></EntityDescriptor>"#
        ))
        .unwrap()
    }

    #[test]
    fn sso_endpoint_requires_a_declared_binding_when_metadata_is_present() {
        let stored = "https://idp.example.test/stored";
        assert_eq!(sso_endpoint(None, stored), Some((REDIRECT, stored.into())));
        assert_eq!(sso_endpoint(None, " "), None);
        for services in [
            "",
            r#"<SingleSignOnService Location="https://idp.example.test/"/>"#,
            r#"<SingleSignOnService Binding="unsupported" Location="https://idp.example.test/"/>"#,
        ] {
            let map = bindings(services);
            assert_eq!(sso_endpoint(Some(&map), ""), None);
            assert_eq!(sso_endpoint(Some(&map), stored), None);
        }
    }

    #[test]
    fn sso_endpoint_prefers_redirect_then_post_and_preserves_the_first_location() {
        let map = bindings(&format!(
            r#"<SingleSignOnService Binding="{POST}" Location="https://idp.example.test/post"/>
               <SingleSignOnService Binding="{REDIRECT}" Location=" http://idp.example.test/first "/>
               <SingleSignOnService Binding="{REDIRECT}" Location="https://idp.example.test/second"/>"#
        ));
        assert_eq!(
            sso_endpoint(Some(&map), " "),
            Some((REDIRECT, "http://idp.example.test/first".into()))
        );
        let map = bindings(&format!(
            r#"<SingleSignOnService Binding="{REDIRECT}"/>
               <SingleSignOnService Binding="{POST}" Location="https://idp.example.test/post"/>"#
        ));
        assert_eq!(
            sso_endpoint(Some(&map), ""),
            Some((POST, "https://idp.example.test/post".into()))
        );
    }

    #[test]
    fn sso_endpoint_validates_the_final_destination_after_override() {
        let stored = "https://idp.example.test/custom?tenant=1";
        for binding in [REDIRECT, POST] {
            let mut map = bindings(&format!(r#"<SingleSignOnService Binding="{binding}"/>"#));
            for invalid in [
                "",
                "   ",
                "/relative",
                "https://",
                "https:///missing-host",
                "mailto:user@example.test",
                "ftp://idp.example.test/sso",
                "https://idp.example.test/\npath",
            ] {
                map.insert(binding.into(), invalid.into());
                assert_eq!(sso_endpoint(Some(&map), ""), None, "{invalid:?}");
                assert_eq!(
                    sso_endpoint(Some(&map), &format!(" {stored} ")),
                    Some((binding, stored.into()))
                );
                if !invalid.trim().is_empty() {
                    map.insert(binding.into(), "https://idp.example.test/valid".into());
                    assert_eq!(sso_endpoint(Some(&map), invalid), None, "{invalid:?}");
                    assert_eq!(sso_endpoint(None, invalid), None, "{invalid:?}");
                }
            }
        }
    }

    fn test_registration(destination: &str, acs: &str, issuer: &str) -> (Registration, Vec<u8>) {
        let cert_pem = include_bytes!("../../../../tests/conformance/identity-saml/sp-cert.pem");
        let key_pem = include_bytes!("../../../../tests/conformance/identity-saml/sp-key.pem");
        let pkey = openssl::pkey::PKey::private_key_from_pem(key_pem).unwrap();
        let rsa = pkey.rsa().unwrap();
        let cert = openssl::x509::X509::from_pem(cert_pem).unwrap();
        let signer = SpSigner::Ring(
            ring::signature::RsaKeyPair::from_der(&rsa.private_key_to_der().unwrap()).unwrap(),
        );
        let key = Arc::new(Key {
            signer,
            certificate: cert.to_der().unwrap(),
        });
        let public =
            include_bytes!("../../../../tests/conformance/identity-saml/sp-public.der").to_vec();
        let reg = Registration {
            id: 1,
            root: "https://auth.example.test".into(),
            acs: url::Url::parse(acs).unwrap(),
            issuer: url::Url::parse(issuer).unwrap(),
            destination: destination.into(),
            binding: POST.into(),
            key,
            entity: "idp".into(),
            pins: Vec::new(),
            audiences: vec![issuer.into()],
            jit: false,
            idp_initiated: false,
            group_attribute: String::new(),
            attribute_map: BTreeMap::new(),
            mappings: Vec::new(),
        };
        (reg, public)
    }

    #[test]
    fn redirect_preserves_destination_query_but_signs_only_binding_fields() {
        let (mut reg, public) = test_registration(
            "https://idp.example.test/sso?tenant=a%2Fb&locale=en",
            "https://auth.example.test/acs",
            "https://auth.example.test/metadata",
        );
        reg.binding = REDIRECT.into();
        let auth = reg.authorization("/apps", "login", None).unwrap();
        let url = url::Url::parse(&auth.location).unwrap();
        let query = url.query().unwrap();
        let binding = query.strip_prefix("tenant=a%2Fb&locale=en&").unwrap();
        let (signed, _) = binding.split_once("&Signature=").unwrap();
        assert!(signed.starts_with("SAMLRequest="));
        assert!(signed.contains("&RelayState="));
        assert!(signed.ends_with(&format!("&SigAlg={}", encoded(RSA_SHA256))));
        let (_, signature) = url.query_pairs().last().unwrap();
        let signature = STANDARD.decode(signature.as_bytes()).unwrap();
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            &public,
        )
        .verify(signed.as_bytes(), &signature)
        .unwrap();
    }

    #[test]
    fn tracking_and_session_jwt_expiry_is_exclusive() {
        let (reg, _) = test_registration(
            "https://idp.example.test/sso",
            "https://auth.example.test/acs",
            "https://auth.example.test/metadata",
        );
        let mut claims = json!({
            "iss": reg.root, "aud": [reg.root], "reg": reg.id, "sub": "relay",
            "saml-authn-request": true, "purpose": "login", "id": "request",
            "nbf": 100, "exp": 190
        });
        assert!(reg.tracking_claims("relay", &claims, 69).is_none());
        assert!(reg.tracking_claims("relay", &claims, 70).is_some());
        for now in [189, 190, 191] {
            assert_eq!(
                reg.tracking_claims("relay", &claims, now).is_some(),
                now < 190
            );
            assert_eq!(session_unexpired(&claims, now), now < 190);
        }
        claims["nbf"] = json!(190);
        assert!(reg.tracking_claims("relay", &claims, 189).is_none());
        for invalid in [json!(0), json!(null), json!("190")] {
            claims["exp"] = invalid;
            assert!(!session_unexpired(&claims, 189));
        }
    }

    fn verify_signed_authn_request(
        xml: &str,
        expected_id: &str,
        sp_public_der: &[u8],
    ) -> Result<(), String> {
        const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
        let doc = uppsala::Parser::new()
            .with_forbid_dtd(true)
            .parse(xml)
            .map_err(|e| format!("parse error: {e}"))?;
        let root = doc.document_element().ok_or("no root")?;
        if doc.get_attribute(root, "ID") != Some(expected_id) {
            return Err("ID mismatch".into());
        }
        let sig_node = XmlDocument::find_element(&doc, DS, "Signature").ok_or("no Signature")?;
        let si_node = XmlDocument::find_element(&doc, DS, "SignedInfo").ok_or("no SignedInfo")?;
        let dv_node = XmlDocument::find_element(&doc, DS, "DigestValue").ok_or("no DigestValue")?;
        let sv_node =
            XmlDocument::find_element(&doc, DS, "SignatureValue").ok_or("no SignatureValue")?;
        let ref_node = XmlDocument::find_element(&doc, DS, "Reference").ok_or("no Reference")?;
        if doc.get_attribute(ref_node, "URI") != Some(&format!("#{expected_id}")) {
            return Err("Reference URI mismatch".into());
        }

        let mut set = NodeSet::tree_without_comments(root, &doc);
        remove_subtree(&doc, sig_node, &mut set);
        let c14n = canonicalize_doc(&doc, C14nMode::Exclusive, Some(&set), &[] as &[&str])
            .map_err(|e| format!("c14n: {e}"))?;
        let digest = Sha256::digest(&c14n);
        let dv_text: String = doc
            .children_iter(dv_node)
            .filter_map(|c| doc.text_content(c))
            .collect();
        let expected_digest = STANDARD
            .decode(dv_text.trim())
            .map_err(|_| "bad digest b64")?;
        if &digest[..] != expected_digest.as_slice() {
            return Err("digest mismatch".into());
        }

        let si_set = NodeSet::tree_without_comments(si_node, &doc);
        let si_c14n = canonicalize_doc(&doc, C14nMode::Exclusive, Some(&si_set), &[] as &[&str])
            .map_err(|e| format!("si c14n: {e}"))?;
        let sv_text: String = doc
            .children_iter(sv_node)
            .filter_map(|c| doc.text_content(c))
            .collect();
        let sig_bytes = STANDARD.decode(sv_text.trim()).map_err(|_| "bad sig b64")?;
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            sp_public_der,
        )
        .verify(&si_c14n, &sig_bytes)
        .map_err(|_| "signature invalid".to_owned())
    }

    #[test]
    fn sign_post_preserves_template_and_verifies_round_trip() {
        let (reg, public) = test_registration(
            "https://idp.example.test/sso",
            "https://auth.example.test/auth/saml/idp/acs",
            "https://auth.example.test/saml/metadata",
        );
        let id = "id-0123456789abcdef0123456789abcdef01234567";
        let unsigned = format!(
            "<samlp:AuthnRequest xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"{id}\" Version=\"2.0\" IssueInstant=\"2026-11-29T00:00:00Z\" Destination=\"{}\" AssertionConsumerServiceURL=\"{}\" ProtocolBinding=\"{POST}\"><saml:Issuer Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:entity\">{}</saml:Issuer><samlp:NameIDPolicy AllowCreate=\"true\"/></samlp:AuthnRequest>",
            escape(&reg.destination),
            escape(reg.acs.as_str()),
            escape(reg.issuer.as_str()),
        );
        let signed = reg.sign_post(&unsigned, id).unwrap();
        assert!(signed.contains("<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/>"));
        assert!(signed.contains("<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>"));
        assert!(signed
            .contains("<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>"));
        verify_signed_authn_request(&signed, id, &public).unwrap();

        let tampered_body = signed.replace(
            "https://idp.example.test/sso",
            "https://evil.example.test/sso",
        );
        assert!(verify_signed_authn_request(&tampered_body, id, &public).is_err());

        let tampered_si = signed.replace("xml-exc-c14n#", "xml-c14n11#");
        assert!(verify_signed_authn_request(&tampered_si, id, &public).is_err());

        let dv_start = signed.find("<ds:DigestValue>").unwrap() + "<ds:DigestValue>".len();
        let mut tampered_dv = signed.clone();
        tampered_dv.replace_range(dv_start..dv_start + 4, "AAAA");
        assert!(verify_signed_authn_request(&tampered_dv, id, &public).is_err());

        let sv_start = signed.find("<ds:SignatureValue>").unwrap() + "<ds:SignatureValue>".len();
        let mut tampered_sv = signed.clone();
        tampered_sv.replace_range(sv_start..sv_start + 4, "AAAA");
        assert!(verify_signed_authn_request(&tampered_sv, id, &public).is_err());
    }

    #[test]
    fn sign_post_round_trips_xml_special_characters_in_urls() {
        let (reg, public) = test_registration(
            "https://idp.example.test/sso?a=1&b=\"quoted\"&c=<x>",
            "https://auth.example.test/auth/saml/idp/acs?foo=bar&baz=1",
            "https://auth.example.test/saml/metadata?tenant=a&b=2",
        );
        let auth = reg.authorization("/apps", "login", None).unwrap();
        let html = auth.post.unwrap();
        let marker = "name=\"SAMLRequest\" value=\"";
        let start = html.find(marker).unwrap() + marker.len();
        let end = start + html[start..].find('"').unwrap();
        let decoded_attr = html[start..end]
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&#34;", "\"")
            .replace("&#39;", "'")
            .replace("&#43;", "+");
        let xml = String::from_utf8(STANDARD.decode(decoded_attr).unwrap()).unwrap();
        let id_start = xml.find(" ID=\"").unwrap() + 5;
        let id_end = id_start + xml[id_start..].find('"').unwrap();
        let id = &xml[id_start..id_end];
        verify_signed_authn_request(&xml, id, &public).unwrap();
    }
}
